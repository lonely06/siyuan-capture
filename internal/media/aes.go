package media

import (
	"crypto/aes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrPayloadTooLarge is returned when downloaded/decrypted media exceeds its configured size quota.
var ErrPayloadTooLarge = errors.New("media payload exceeds size quota")

// ParseCDNAESKey resolves a WeChat CDN 16-byte AES-128 key supporting all live formats:
//  1. image_item.aeskey: 32-char ASCII hex string
//  2. media.aes_key: Base64(16 raw bytes)
//  3. media.aes_key: Base64(32-char ASCII hex string) -> hex-decoded to 16 bytes
//
// Returns (nil, nil) when both inputs are empty (plaintext image without encryption key).
func ParseCDNAESKey(imageHexKey, mediaB64Key string) ([]byte, error) {
	if h := strings.TrimSpace(imageHexKey); h != "" {
		if len(h) != 32 {
			return nil, fmt.Errorf("invalid image aeskey hex length %d (want 32)", len(h))
		}
		key, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("decode image aeskey hex: %w", err)
		}
		return key, nil
	}

	b64 := strings.TrimSpace(mediaB64Key)
	if b64 == "" {
		return nil, nil
	}

	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		// Try raw std encoding as fallback if padding was stripped
		decoded, err = base64.RawStdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("base64 decode media aes_key: %w", err)
		}
	}

	switch len(decoded) {
	case 16:
		return decoded, nil
	case 32:
		key, err := hex.DecodeString(string(decoded))
		if err != nil {
			return nil, fmt.Errorf("media aes_key decoded to 32 non-hex bytes: %w", err)
		}
		return key, nil
	default:
		return nil, fmt.Errorf("unsupported media aes_key decoded length: %d", len(decoded))
	}
}

// EncryptAES128ECB encrypts plaintext using AES-128-ECB + PKCS#7 padding (primarily for tests).
func EncryptAES128ECB(plaintext, key []byte) ([]byte, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("invalid AES-128 key length %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padLen := aes.BlockSize - (len(plaintext) % aes.BlockSize)
	padded := make([]byte, len(plaintext)+padLen)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	out := make([]byte, len(padded))
	for off := 0; off < len(padded); off += aes.BlockSize {
		block.Encrypt(out[off:off+aes.BlockSize], padded[off:off+aes.BlockSize])
	}
	return out, nil
}

// DecryptAES128ECB decrypts AES-128-ECB + PKCS#7 ciphertext in memory.
func DecryptAES128ECB(ciphertext, key []byte) ([]byte, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("invalid AES-128 key length %d", len(key))
	}
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid AES-128-ECB ciphertext length %d", len(ciphertext))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ciphertext))
	for off := 0; off < len(ciphertext); off += aes.BlockSize {
		block.Decrypt(out[off:off+aes.BlockSize], ciphertext[off:off+aes.BlockSize])
	}
	return unpadPKCS7(out)
}

// DecryptAES128ECBStream streams AES-128-ECB + PKCS#7 decryption from r to w in bounded RAM (~64 KiB),
// enforcing maxPlainBytes and computing plaintext SHA-256 and MD5 simultaneously.
// If key is nil, streams plaintext directly with the same quota and hash calculation.
func DecryptAES128ECBStream(r io.Reader, w io.Writer, key []byte, maxPlainBytes int64) (written int64, sha256Hex string, md5Hex string, err error) {
	shaHasher := sha256.New()
	md5Hasher := md5.New()
	mw := io.MultiWriter(w, shaHasher, md5Hasher)

	if len(key) == 0 {
		limited := io.LimitReader(r, maxPlainBytes+1)
		n, copyErr := io.Copy(mw, limited)
		if copyErr != nil {
			return 0, "", "", copyErr
		}
		if n > maxPlainBytes {
			return 0, "", "", ErrPayloadTooLarge
		}
		return n, hex.EncodeToString(shaHasher.Sum(nil)), hex.EncodeToString(md5Hasher.Sum(nil)), nil
	}

	if len(key) != 16 {
		return 0, "", "", fmt.Errorf("invalid AES-128 key length %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return 0, "", "", err
	}

	// Maximum valid ciphertext length for maxPlainBytes is ((maxPlainBytes/16)+1)*16.
	maxCipherBytes := ((maxPlainBytes / aes.BlockSize) + 1) * aes.BlockSize
	var totalCipher int64

	const readBufSize = 32 * 1024
	readBuf := make([]byte, readBufSize)
	// carry holds unaligned trailing bytes + always retains at least the final 16-byte block until EOF.
	var carry []byte
	plainBuf := make([]byte, readBufSize+aes.BlockSize)

	for {
		n, readErr := r.Read(readBuf)
		if n > 0 {
			totalCipher += int64(n)
			if totalCipher > maxCipherBytes {
				return 0, "", "", ErrPayloadTooLarge
			}
			carry = append(carry, readBuf[:n]...)

			// Always hold back at least 16 bytes so we can unpad the true final block at EOF.
			if len(carry) > aes.BlockSize {
				fullBlocks := ((len(carry) - 1) / aes.BlockSize) * aes.BlockSize
				if fullBlocks > 0 {
					if cap(plainBuf) < fullBlocks {
						plainBuf = make([]byte, fullBlocks)
					}
					dst := plainBuf[:fullBlocks]
					for off := 0; off < fullBlocks; off += aes.BlockSize {
						block.Decrypt(dst[off:off+aes.BlockSize], carry[off:off+aes.BlockSize])
					}
					if written+int64(fullBlocks) > maxPlainBytes {
						return 0, "", "", ErrPayloadTooLarge
					}
					if _, wErr := mw.Write(dst); wErr != nil {
						return 0, "", "", wErr
					}
					written += int64(fullBlocks)
					rem := copy(carry, carry[fullBlocks:])
					carry = carry[:rem]
				}
			}
		}

		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return 0, "", "", readErr
		}
	}

	if len(carry) == 0 || len(carry)%aes.BlockSize != 0 {
		return 0, "", "", fmt.Errorf("invalid AES-128-ECB ciphertext final block length %d", len(carry))
	}

	finalPlain := make([]byte, len(carry))
	for off := 0; off < len(carry); off += aes.BlockSize {
		block.Decrypt(finalPlain[off:off+aes.BlockSize], carry[off:off+aes.BlockSize])
	}
	unpadded, err := unpadPKCS7(finalPlain)
	if err != nil {
		return 0, "", "", err
	}
	if written+int64(len(unpadded)) > maxPlainBytes {
		return 0, "", "", ErrPayloadTooLarge
	}
	if len(unpadded) > 0 {
		if _, wErr := mw.Write(unpadded); wErr != nil {
			return 0, "", "", wErr
		}
		written += int64(len(unpadded))
	}

	return written, hex.EncodeToString(shaHasher.Sum(nil)), hex.EncodeToString(md5Hasher.Sum(nil)), nil
}

func unpadPKCS7(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, errors.New("invalid PKCS#7 padded length")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(data) {
		return nil, errors.New("invalid PKCS#7 padding byte")
	}
	for i := len(data) - pad; i < len(data); i++ {
		if int(data[i]) != pad {
			return nil, errors.New("invalid PKCS#7 padding content")
		}
	}
	return data[:len(data)-pad], nil
}
