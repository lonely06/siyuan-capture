package media

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	webassets "github.com/lonely06/siyuan-capture/web"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

const (
	// SilkSampleRate is the target output PCM/WAV sample rate (24 kHz mono 16-bit).
	SilkSampleRate = 24000
	// SilkMaxMemoryPages caps Wasm linear memory at 512 pages = 32 MiB.
	SilkMaxMemoryPages = 512
	// SilkMaxMemoryBytes is 32 MiB.
	SilkMaxMemoryBytes = SilkMaxMemoryPages * 65536
	// SilkDecodeTimeout bounds a single SILK decode execution in Wasm.
	SilkDecodeTimeout = 3 * time.Second
	// SilkMaxInputBytes caps compressed input audio size fed to Wasm (5 MiB).
	SilkMaxInputBytes = 5 * 1024 * 1024
	// SilkMaxOutputPCMBytes caps decoded PCM size at 15 MiB (~5.4 minutes at 24kHz 16-bit mono)
	// to defeat silent-frame decompression bombs.
	SilkMaxOutputPCMBytes = 15 * 1024 * 1024
)

var (
	ErrInvalidSilkWasm     = errors.New("embedded silk.wasm SHA-256 verification failed")
	ErrPCMDecompressionBomb = errors.New("decoded PCM exceeds 15 MiB safety limit")
	ErrSilkDecodeFailed    = errors.New("SILK wasm decode failed")
)

// trampolineWasm is a 78-byte pure WebAssembly module that imports silk.wasm's exported
// funcref table ("silk"."D", 39 entries) and exports invoke(tableIdx, fn, inputPtr, sampleRate, cbHandle) -> i32
// using call_indirect. This allows wazero to invoke Embind-registered functions directly.
var trampolineWasm = []byte{
	// Magic + Version
	0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
	// Section 1 (Type): 2 types
	0x01, 0x12, 0x02,
	0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, // type 0: (i32, i32, i32, i32) -> i32
	0x60, 0x05, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, // type 1: (i32, i32, i32, i32, i32) -> i32
	// Section 2 (Import): table "silk"."D" funcref min=39 max=39
	0x02, 0x0d, 0x01,
	0x04, 's', 'i', 'l', 'k',
	0x01, 'D',
	0x01, 0x70, 0x01, 0x27, 0x27,
	// Section 3 (Function): func 0 -> type 1
	0x03, 0x02, 0x01, 0x01,
	// Section 7 (Export): "invoke" -> func 0
	0x07, 0x0a, 0x01,
	0x06, 'i', 'n', 'v', 'o', 'k', 'e',
	0x00, 0x00,
	// Section 10 (Code): 1 function body
	0x0a, 0x11, 0x01,
	0x0f, 0x00, // body size=15, 0 locals
	0x20, 0x01, // local.get 1 (fn)
	0x20, 0x02, // local.get 2 (inputPtr)
	0x20, 0x03, // local.get 3 (sampleRate)
	0x20, 0x04, // local.get 4 (cbHandle)
	0x20, 0x00, // local.get 0 (tableIdx)
	0x11, 0x00, 0x00, // call_indirect type=0 table=0
	0x0b, // end
}

// VoiceTranscodeResult describes the outcome of processing an incoming voice audio buffer.
type VoiceTranscodeResult struct {
	Data       []byte
	Extension  string // ".wav", ".mp3", ".ogg", ".silk", etc.
	MimeType   string
	DurationMS int
	Status     string // "converted_wav", "passthrough", "fallback_silk"
	FallbackReason string
}

// SilkTranscoder runs embedded silk.wasm inside a constrained pure-Go wazero WebAssembly sandbox.
type SilkTranscoder struct {
	mu                sync.Mutex
	wasmBytes         []byte
	compileCache      wazero.CompilationCache
	maxInputBytes     int
	maxOutputPCMBytes int
	timeout           time.Duration
}

// NewSilkTranscoder verifies the embedded silk.wasm SHA-256 digest and prepares the transcoder.
func NewSilkTranscoder() (*SilkTranscoder, error) {
	sum := sha256.Sum256(webassets.SilkWasm)
	got := hex.EncodeToString(sum[:])
	if got != webassets.SilkWasmSHA256 {
		return nil, fmt.Errorf("%w: got %s, want %s", ErrInvalidSilkWasm, got, webassets.SilkWasmSHA256)
	}
	return &SilkTranscoder{
		wasmBytes:         webassets.SilkWasm,
		compileCache:      wazero.NewCompilationCache(),
		maxInputBytes:     SilkMaxInputBytes,
		maxOutputPCMBytes: SilkMaxOutputPCMBytes,
		timeout:           SilkDecodeTimeout,
	}, nil
}

// SetMaxInputBytes overrides the maximum compressed voice input accepted by the sandbox (clamped to [64 KiB, 25 MiB]).
func (t *SilkTranscoder) SetMaxInputBytes(limit int) {
	if t == nil || limit <= 0 {
		return
	}
	const minLimit = 64 << 10
	const maxLimit = 25 << 20
	if limit < minLimit {
		limit = minLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	t.mu.Lock()
	t.maxInputBytes = limit
	t.mu.Unlock()
}

// IsSilkHeader detects standard Tencent/WeChat SILK_V3 headers (both raw "#!SILK_V3" and WeChat "\x02#!SILK_V3").
func IsSilkHeader(data []byte) bool {
	if len(data) < 9 {
		return false
	}
	return bytes.HasPrefix(data, []byte("#!SILK_V3")) ||
		(data[0] == 0x02 && bytes.HasPrefix(data[1:], []byte("#!SILK_V3")))
}

// DetectAudioFormat inspects non-SILK audio magic headers for passthrough handling.
func DetectAudioFormat(data []byte) (ext, mime string, ok bool) {
	if len(data) >= 12 && bytes.Equal(data[0:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WAVE")) {
		return ".wav", "audio/wav", true
	}
	if len(data) >= 4 && bytes.Equal(data[0:4], []byte("OggS")) {
		return ".ogg", "audio/ogg", true
	}
	if len(data) >= 3 && bytes.Equal(data[0:3], []byte("ID3")) {
		return ".mp3", "audio/mpeg", true
	}
	if len(data) >= 2 && data[0] == 0xFF && (data[1]&0xE0) == 0xE0 {
		return ".mp3", "audio/mpeg", true
	}
	if len(data) >= 8 && bytes.Equal(data[4:8], []byte("ftyp")) {
		return ".m4a", "audio/mp4", true
	}
	if len(data) >= 4 && bytes.Equal(data[0:4], []byte("fLaC")) {
		return ".flac", "audio/flac", true
	}
	return "", "", false
}

// ProcessVoice converts WeChat SILK audio to 24kHz 16-bit mono WAV inside the wazero sandbox.
// Non-SILK standard audio (MP3/OGG/WAV/M4A/FLAC) is passed through untouched.
// Any decode error, timeout, or bomb detection gracefully falls back to preserving the original .silk bytes.
func (t *SilkTranscoder) ProcessVoice(ctx context.Context, raw []byte) VoiceTranscodeResult {
	if !IsSilkHeader(raw) {
		if ext, mime, ok := DetectAudioFormat(raw); ok {
			return VoiceTranscodeResult{
				Data:      raw,
				Extension: ext,
				MimeType:  mime,
				Status:    "passthrough",
			}
		}
		// Unknown non-SILK voice payload: preserve original bytes safely.
		return VoiceTranscodeResult{
			Data:           raw,
			Extension:      ".silk",
			MimeType:       "application/octet-stream",
			Status:         "fallback_silk",
			FallbackReason: "unrecognized audio header",
		}
	}

	wavData, durationMS, err := t.DecodeSilkToWAV(ctx, raw)
	if err != nil {
		return VoiceTranscodeResult{
			Data:           raw,
			Extension:      ".silk",
			MimeType:       "application/octet-stream",
			Status:         "fallback_silk",
			FallbackReason: err.Error(),
		}
	}

	return VoiceTranscodeResult{
		Data:       wavData,
		Extension:  ".wav",
		MimeType:   "audio/wav",
		DurationMS: durationMS,
		Status:     "converted_wav",
	}
}

// DecodeSilkToWAV decodes raw SILK v3 bytes into a standard 24kHz 16-bit mono WAV byte slice
// using a fresh isolated wazero runtime capped at 32 MiB linear memory, 3s timeout, and 15 MiB PCM output.
func (t *SilkTranscoder) DecodeSilkToWAV(ctx context.Context, silkBytes []byte) ([]byte, int, error) {
	if len(silkBytes) == 0 {
		return nil, 0, errors.New("empty SILK input")
	}
	if !IsSilkHeader(silkBytes) {
		return nil, 0, errors.New("input is not SILK_V3 format")
	}
	// Serialize sandbox runs so concurrent voice messages never stack multiple 32 MiB Wasm heaps.
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(silkBytes) > t.maxInputBytes {
		return nil, 0, fmt.Errorf("SILK input %d bytes exceeds limit %d", len(silkBytes), t.maxInputBytes)
	}

	runCtx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()

	rCfg := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(SilkMaxMemoryPages).
		WithCloseOnContextDone(true)
	if t.compileCache != nil {
		rCfg = rCfg.WithCompilationCache(t.compileCache)
	}

	rt := wazero.NewRuntimeWithConfig(runCtx, rCfg)
	defer func() { _ = rt.Close(context.Background()) }()

	state := &embindState{
		uint8ViewTypes: make(map[uint32]bool),
		maxPCMBytes:    t.maxOutputPCMBytes,
	}

	// Register Embind host bridge module "a"
	if err := registerEmbindHostModule(runCtx, rt, state); err != nil {
		return nil, 0, fmt.Errorf("register host module: %w", err)
	}

	// Instantiate silk.wasm as module "silk" so trampoline can import its exported table "D".
	silkMod, err := rt.InstantiateWithConfig(runCtx, t.wasmBytes, wazero.NewModuleConfig().WithName("silk"))
	if err != nil {
		return nil, 0, fmt.Errorf("instantiate silk.wasm: %w", err)
	}

	// Run Emscripten static constructors (y) which register silk_decode and memory_view types.
	ctorFn := silkMod.ExportedFunction("y")
	if ctorFn == nil {
		return nil, 0, errors.New("silk.wasm missing ctor export y")
	}
	if _, err := ctorFn.Call(runCtx); err != nil {
		return nil, 0, fmt.Errorf("init silk.wasm ctors: %w", err)
	}
	if !state.hasDecode {
		return nil, 0, errors.New("silk.wasm did not register silk_decode")
	}

	// Instantiate 78-byte call_indirect trampoline importing silk.D
	trampMod, err := rt.InstantiateWithConfig(runCtx, trampolineWasm, wazero.NewModuleConfig().WithName("trampoline"))
	if err != nil {
		return nil, 0, fmt.Errorf("instantiate trampoline: %w", err)
	}

	mallocFn := silkMod.ExportedFunction("A")
	invokeFn := trampMod.ExportedFunction("invoke")
	if mallocFn == nil || invokeFn == nil {
		return nil, 0, errors.New("missing required wasm exports")
	}

	// Embind std::string wire layout: [uint32 byteLength][raw bytes][0x00]
	allocSize := uint64(4 + len(silkBytes) + 1)
	resPtr, err := mallocFn.Call(runCtx, allocSize)
	if err != nil || len(resPtr) == 0 || resPtr[0] == 0 {
		return nil, 0, fmt.Errorf("wasm malloc(%d) failed: %w", allocSize, err)
	}
	inputPtr := uint32(resPtr[0])

	mem := silkMod.Memory()
	if !mem.WriteUint32Le(inputPtr, uint32(len(silkBytes))) ||
		!mem.Write(inputPtr+4, silkBytes) ||
		!mem.WriteByte(inputPtr+4+uint32(len(silkBytes)), 0) {
		return nil, 0, errors.New("failed writing SILK input into wasm linear memory")
	}

	// Invoke silk_decode(inputPtr, 24000, cbHandle=10) via call_indirect trampoline.
	callRes, err := invokeFn.Call(
		runCtx,
		uint64(state.decodeInvoker),
		uint64(state.decodeFn),
		uint64(inputPtr),
		uint64(SilkSampleRate),
		uint64(10),
	)
	if state.err != nil {
		return nil, 0, state.err
	}
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrSilkDecodeFailed, err)
	}
	if len(callRes) == 0 {
		return nil, 0, ErrSilkDecodeFailed
	}
	durationMS := int(int32(callRes[0]))
	if durationMS <= 0 || len(state.pcm) == 0 {
		return nil, 0, fmt.Errorf("%w: empty decoded audio (duration=%d)", ErrSilkDecodeFailed, durationMS)
	}

	wav := WrapPCMAsWAV(state.pcm, SilkSampleRate, 1, 16)
	return wav, durationMS, nil
}

type embindState struct {
	uint8ViewTypes map[uint32]bool
	decodeInvoker  uint32
	decodeFn       uint32
	hasDecode      bool
	maxPCMBytes    int
	pendingPCM     []byte
	pcm            []byte
	err            error
}

func (s *embindState) readCString(m api.Module, ptr uint32) string {
	if m == nil || m.Memory() == nil {
		return ""
	}
	mem := m.Memory()
	var buf []byte
	for i := uint32(0); i < 256; i++ {
		b, ok := mem.ReadByte(ptr + i)
		if !ok || b == 0 {
			break
		}
		buf = append(buf, b)
	}
	return string(buf)
}

func registerEmbindHostModule(ctx context.Context, rt wazero.Runtime, st *embindState) error {
	noop1 := func(context.Context, api.Module, uint32) {}
	noop2 := func(context.Context, api.Module, uint32, uint32) {}
	noop3 := func(context.Context, api.Module, uint32, uint32, uint32) {}
	noop4 := func(context.Context, api.Module, uint32, uint32, uint32, uint32) {}
	noop5 := func(context.Context, api.Module, uint32, uint32, uint32, uint32, uint32) {}

	_, err := rt.NewHostModuleBuilder("a").
		// a.a: _embind_register_memory_view(rawType, dataTypeIndex, name)
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, rawType, idx, namePtr uint32) {
			if idx == 1 { // Uint8Array
				st.uint8ViewTypes[rawType] = true
			}
		}).Export("a").
		// a.b: _embind_register_integer
		NewFunctionBuilder().WithFunc(noop5).Export("b").
		// a.c: _embind_register_function(namePtr, argCount, rawArgTypes, sigPtr, rawInvoker, fn, isAsync, isNonnull)
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, namePtr, argCount, rawArgTypes, sigPtr, rawInvoker, fn, isAsync, isNonnull uint32) {
			name := st.readCString(m, namePtr)
			if name == "silk_decode" {
				st.decodeInvoker = rawInvoker
				st.decodeFn = fn
				st.hasDecode = true
			}
		}).Export("c").
		// a.d: _emval_decref
		NewFunctionBuilder().WithFunc(noop1).Export("d").
		// a.e: _embind_register_std_wstring
		NewFunctionBuilder().WithFunc(noop3).Export("e").
		// a.f: _embind_register_emval
		NewFunctionBuilder().WithFunc(noop2).Export("f").
		// a.g: _emval_run_destructors
		NewFunctionBuilder().WithFunc(noop1).Export("g").
		// a.h: _emval_get_method_caller
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, argCount, argTypes, kind uint32) uint32 {
			return 0
		}).Export("h").
		// a.i: _emval_call_method(caller, handle, destructorsRef, args) -> f64
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, caller, handle, destructorsRef, args uint32) float64 {
			if handle == 10 && len(st.pendingPCM) > 0 {
				st.pcm = st.pendingPCM
				st.pendingPCM = nil
			}
			return 2 // undefined handle
		}).Export("i").
		// a.j: _emval_take_value(type, argPtr) -> handle
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, typeID, argPtr uint32) uint32 {
			if st.uint8ViewTypes[typeID] {
				mem := m.Memory()
				length, ok1 := mem.ReadUint32Le(argPtr)
				dataPtr, ok2 := mem.ReadUint32Le(argPtr + 4)
				if !ok1 || !ok2 {
					st.err = errors.New("failed reading wasm memory_view struct")
					_ = m.CloseWithExitCode(ctx, 1)
					return 2
				}
				if int(length) > st.maxPCMBytes {
					st.err = fmt.Errorf("%w: got %d bytes (limit %d)", ErrPCMDecompressionBomb, length, st.maxPCMBytes)
					_ = m.CloseWithExitCode(ctx, 1)
					return 2
				}
				if length > 0 {
					view, ok := mem.Read(dataPtr, length)
					if !ok {
						st.err = errors.New("failed reading decoded PCM bytes from wasm memory")
						_ = m.CloseWithExitCode(ctx, 1)
						return 2
					}
					cp := make([]byte, len(view))
					copy(cp, view)
					st.pendingPCM = cp
				}
				return 12
			}
			return 2
		}).Export("j").
		// a.k: _embind_register_float
		NewFunctionBuilder().WithFunc(noop3).Export("k").
		// a.l: _embind_register_bigint(rawType, name, size, min, max)
		NewFunctionBuilder().WithFunc(func(context.Context, api.Module, uint32, uint32, uint32, uint64, uint64) {}).Export("l").
		// a.m: _embind_register_emval_alt
		NewFunctionBuilder().WithFunc(noop1).Export("m").
		// a.n: _embind_register_std_string
		NewFunctionBuilder().WithFunc(noop2).Export("n").
		// a.o: _embind_register_bool
		NewFunctionBuilder().WithFunc(noop4).Export("o").
		// a.p: _embind_register_void
		NewFunctionBuilder().WithFunc(noop2).Export("p").
		// a.q: _emval_incref
		NewFunctionBuilder().WithFunc(noop1).Export("q").
		// a.r: proc_exit
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, code uint32) {
			if code != 0 && st.err == nil {
				st.err = fmt.Errorf("%w: wasm exited with code %d", ErrSilkDecodeFailed, code)
			}
			_ = m.CloseWithExitCode(ctx, code)
		}).Export("r").
		// a.s: exit_runtime
		NewFunctionBuilder().WithFunc(func(context.Context, api.Module) {}).Export("s").
		// a.t: emscripten_set_timeout
		NewFunctionBuilder().WithFunc(func(context.Context, api.Module, uint32, float64) uint32 {
			return 0
		}).Export("t").
		// a.u: __cxa_throw
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, ptr, typ, dtor uint32) {
			if st.err == nil {
				st.err = fmt.Errorf("%w: wasm C++ exception", ErrSilkDecodeFailed)
			}
			_ = m.CloseWithExitCode(ctx, 1)
		}).Export("u").
		// a.v: abort
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module) {
			if st.err == nil {
				st.err = fmt.Errorf("%w: wasm aborted", ErrSilkDecodeFailed)
			}
			_ = m.CloseWithExitCode(ctx, 1)
		}).Export("v").
		// a.w: emscripten_resize_heap(requestedSize) -> 1 (ok) / 0 (fail)
		NewFunctionBuilder().WithFunc(func(ctx context.Context, m api.Module, requestedBytes uint32) uint32 {
			if requestedBytes > SilkMaxMemoryBytes {
				return 0
			}
			mem := m.Memory()
			currentSize := mem.Size()
			if requestedBytes <= currentSize {
				return 1
			}
			needPages := (requestedBytes - currentSize + 65535) / 65536
			currentPages := currentSize / 65536
			if currentPages+needPages > SilkMaxMemoryPages {
				return 0
			}
			if _, ok := mem.Grow(needPages); !ok {
				return 0
			}
			return 1
		}).Export("w").
		Instantiate(ctx)

	return err
}

// WrapPCMAsWAV prepends a standard 44-byte RIFF/WAVE header to raw signed little-endian PCM bytes.
func WrapPCMAsWAV(pcm []byte, sampleRate, channels, bitsPerSample int) []byte {
	byteRate := sampleRate * channels * (bitsPerSample / 8)
	blockAlign := channels * (bitsPerSample / 8)
	dataSize := uint32(len(pcm))
	riffSize := 36 + dataSize

	out := make([]byte, 44+len(pcm))
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], riffSize)
	copy(out[8:12], "WAVE")
	copy(out[12:16], "fmt ")
	binary.LittleEndian.PutUint32(out[16:20], 16) // PCM fmt chunk size
	binary.LittleEndian.PutUint16(out[20:22], 1)  // AudioFormat = 1 (PCM)
	binary.LittleEndian.PutUint16(out[22:24], uint16(channels))
	binary.LittleEndian.PutUint32(out[24:28], uint32(sampleRate))
	binary.LittleEndian.PutUint32(out[28:32], uint32(byteRate))
	binary.LittleEndian.PutUint16(out[32:34], uint16(blockAlign))
	binary.LittleEndian.PutUint16(out[34:36], uint16(bitsPerSample))
	copy(out[36:40], "data")
	binary.LittleEndian.PutUint32(out[40:44], dataSize)
	copy(out[44:], pcm)
	return out
}
