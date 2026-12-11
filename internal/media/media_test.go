package media

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestParseCDNAESKeyDualFormats(t *testing.T) {
	rawKey, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	hexKey := "00112233445566778899aabbccddeeff"
	b64Raw := base64.StdEncoding.EncodeToString(rawKey)
	b64Hex := base64.StdEncoding.EncodeToString([]byte(hexKey))

	// 1. Direct image_item.aeskey (32-char hex)
	k1, err := ParseCDNAESKey(hexKey, "")
	if err != nil || !bytes.Equal(k1, rawKey) {
		t.Fatalf("direct hex key failed: err=%v key=%x", err, k1)
	}
	// 2. media.aes_key base64(16 raw bytes)
	k2, err := ParseCDNAESKey("", b64Raw)
	if err != nil || !bytes.Equal(k2, rawKey) {
		t.Fatalf("b64 raw key failed: err=%v key=%x", err, k2)
	}
	// 3. media.aes_key base64(32 ASCII hex chars)
	k3, err := ParseCDNAESKey("", b64Hex)
	if err != nil || !bytes.Equal(k3, rawKey) {
		t.Fatalf("b64 hex key failed: err=%v key=%x", err, k3)
	}
	// 4. Plaintext (both empty)
	k4, err := ParseCDNAESKey("", "")
	if err != nil || k4 != nil {
		t.Fatalf("empty key should return nil, nil: err=%v key=%v", err, k4)
	}
}

func TestDecryptAES128ECBStream(t *testing.T) {
	key, _ := hex.DecodeString("fedcba98765432100123456789abcdef")
	// Test multiple sizes: exact block multiple, non-multiple, multi-chunk > 64KB
	for _, size := range []int{0, 1, 15, 16, 17, 4107, 100000} {
		plain := make([]byte, size)
		for i := range plain {
			plain[i] = byte((i * 31) % 251)
		}
		ct, err := EncryptAES128ECB(plain, key)
		if err != nil {
			t.Fatalf("encrypt size %d: %v", size, err)
		}
		var out bytes.Buffer
		n, sha, md5sum, err := DecryptAES128ECBStream(bytes.NewReader(ct), &out, key, int64(size+100))
		if err != nil {
			t.Fatalf("decrypt stream size %d: %v", size, err)
		}
		if n != int64(size) || !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("mismatch size %d: got %d bytes", size, n)
		}
		if len(sha) != 64 || len(md5sum) != 32 {
			t.Fatalf("unexpected digest lengths: sha=%d md5=%d", len(sha), len(md5sum))
		}
	}

	// Quota exceeded check
	big := bytes.Repeat([]byte("A"), 1024)
	ct, _ := EncryptAES128ECB(big, key)
	var out bytes.Buffer
	_, _, _, err := DecryptAES128ECBStream(bytes.NewReader(ct), &out, key, 512)
	if err != ErrPayloadTooLarge {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}
}

func TestSilkTranscoderWazeroSandbox(t *testing.T) {
	tr, err := NewSilkTranscoder()
	if err != nil {
		t.Fatalf("NewSilkTranscoder failed: %v", err)
	}

	silkBytes, err := os.ReadFile(filepath.Join("testdata", "sample_440hz.silk"))
	if err != nil {
		t.Fatalf("read sample_440hz.silk: %v", err)
	}
	if !IsSilkHeader(silkBytes) {
		t.Fatalf("sample_440hz.silk not recognized as SILK")
	}

	res := tr.ProcessVoice(context.Background(), silkBytes)
	if res.Status != "converted_wav" {
		t.Fatalf("expected converted_wav, got status=%s reason=%s", res.Status, res.FallbackReason)
	}
	if res.Extension != ".wav" || res.MimeType != "audio/wav" {
		t.Fatalf("unexpected wav metadata: ext=%s mime=%s", res.Extension, res.MimeType)
	}
	if len(res.Data) <= 44 {
		t.Fatalf("wav output too small: %d", len(res.Data))
	}
	if string(res.Data[0:4]) != "RIFF" || string(res.Data[8:12]) != "WAVE" {
		t.Fatalf("invalid RIFF/WAVE header")
	}
	sr := binary.LittleEndian.Uint32(res.Data[24:28])
	bits := binary.LittleEndian.Uint16(res.Data[34:36])
	channels := binary.LittleEndian.Uint16(res.Data[22:24])
	if sr != 24000 || bits != 16 || channels != 1 {
		t.Fatalf("unexpected wav format: sr=%d bits=%d ch=%d", sr, bits, channels)
	}
	t.Logf("Wazero SILK->WAV decoded cleanly: %d silk bytes -> %d wav bytes, duration=%dms", len(silkBytes), len(res.Data), res.DurationMS)

	// Passthrough MP3
	mp3Fake := append([]byte("ID3\x03\x00\x00\x00\x00\x00\x00"), bytes.Repeat([]byte{0xFF}, 64)...)
	mp3Res := tr.ProcessVoice(context.Background(), mp3Fake)
	if mp3Res.Status != "passthrough" || mp3Res.Extension != ".mp3" || !bytes.Equal(mp3Res.Data, mp3Fake) {
		t.Fatalf("expected mp3 passthrough, got %+v", mp3Res)
	}

	// Corrupted SILK must gracefully fall back to preserving original .silk bytes (zero data loss!)
	corruptSilk := append([]byte("\x02#!SILK_V3"), bytes.Repeat([]byte{0xFF, 0xFE, 0x00, 0x01}, 32)...)
	fbRes := tr.ProcessVoice(context.Background(), corruptSilk)
	if fbRes.Status != "fallback_silk" || fbRes.Extension != ".silk" || !bytes.Equal(fbRes.Data, corruptSilk) {
		t.Fatalf("expected fallback_silk preserving raw bytes, got status=%s ext=%s len=%d", fbRes.Status, fbRes.Extension, len(fbRes.Data))
	}

	// Decompression bomb guard test (tiny artificial maxOutputPCMBytes limit)
	trSmall := &SilkTranscoder{
		wasmBytes:         tr.wasmBytes,
		maxInputBytes:     SilkMaxInputBytes,
		maxOutputPCMBytes: 1024, // 1 KiB limit vs 24 KiB decoded PCM
		timeout:           SilkDecodeTimeout,
	}
	bombRes := trSmall.ProcessVoice(context.Background(), silkBytes)
	if bombRes.Status != "fallback_silk" {
		t.Fatalf("expected fallback_silk on PCM bomb limit, got status=%s", bombRes.Status)
	}
}
