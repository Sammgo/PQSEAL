package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
)

// Sealed file format:
//
//	[6]  "PQSEAL"       magic
//	[1]  0x01           version
//	[1]  schemeID
//	[4]  params_len (LE)
//	[N]  params JSON
//	[4]  kem_ct_len (LE)
//	[N]  KEM ciphertext (SerializeCiphertext output)
//	[12] AES-GCM nonce
//	[8]  encrypted_len (LE)
//	[N]  AES-256-GCM ciphertext

var sealMagic = [6]byte{'P', 'Q', 'S', 'E', 'A', 'L'}

const sealVersion = byte(0x01)

// SealFile encrypts inputPath for the holder of ek, writing a sealed file to outputPath.
// It uses KEM to encapsulate a 32-byte key, then AES-256-GCM for the file payload.
func SealFile(ek *KEMEncapsulationKey, kem *KEM, schemeID byte, inputPath, outputPath string) error {
	plaintext, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("reading input: %w", err)
	}

	ss, kemCT, err := kem.KEMEncaps(ek)
	if err != nil {
		return fmt.Errorf("KEM encapsulation: %w", err)
	}

	block, err := aes.NewCipher(ss[:])
	if err != nil {
		return fmt.Errorf("AES init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("GCM init: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize()) // 12 bytes
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("nonce generation: %w", err)
	}
	encrypted := gcm.Seal(nil, nonce, plaintext, nil)

	f, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("creating output: %w", err)
	}

	// Header
	f.Write(sealMagic[:])
	f.Write([]byte{sealVersion, schemeID})

	// Params
	paramsJSON, _ := json.Marshal(ek.PKE.Params)
	binary.Write(f, binary.LittleEndian, uint32(len(paramsJSON)))
	f.Write(paramsJSON)

	// KEM ciphertext
	binary.Write(f, binary.LittleEndian, uint32(len(kemCT.Bytes)))
	f.Write(kemCT.Bytes)

	// Payload
	f.Write(nonce)
	binary.Write(f, binary.LittleEndian, uint64(len(encrypted)))
	f.Write(encrypted)

	if err := f.Close(); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}
	os.Remove(inputPath)
	return nil
}

// UnsealFile decrypts a sealed file using the provided keypair, writing plaintext to outputPath.
func UnsealFile(ek *KEMEncapsulationKey, dk *KEMDecapsulationKey, kem *KEM, inputPath, outputPath string) error {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return fmt.Errorf("reading sealed file: %w", err)
	}
	if len(data) < 8 {
		return fmt.Errorf("file too short to be a sealed pqseal file")
	}

	var magic [6]byte
	copy(magic[:], data[0:6])
	if magic != sealMagic {
		return fmt.Errorf("not a pqseal sealed file (bad magic)")
	}
	if data[6] != sealVersion {
		return fmt.Errorf("unsupported sealed file version %d", data[6])
	}
	offset := 8 // skip magic + version + schemeID

	// Parse params
	if offset+4 > len(data) {
		return fmt.Errorf("truncated header")
	}
	paramsLen := int(binary.LittleEndian.Uint32(data[offset:]))
	offset += 4
	if offset+paramsLen > len(data) {
		return fmt.Errorf("truncated params")
	}
	var params Parameters
	if err := json.Unmarshal(data[offset:offset+paramsLen], &params); err != nil {
		return fmt.Errorf("parsing params: %w", err)
	}
	offset += paramsLen

	// Parse KEM ciphertext
	if offset+4 > len(data) {
		return fmt.Errorf("truncated KEM CT header")
	}
	ctLen := int(binary.LittleEndian.Uint32(data[offset:]))
	offset += 4
	if offset+ctLen > len(data) {
		return fmt.Errorf("truncated KEM CT")
	}
	ctBytes := data[offset : offset+ctLen]
	offset += ctLen

	kemInner, err := DeserializeCiphertext(ctBytes, params, ek.PKE.Ring)
	if err != nil {
		return fmt.Errorf("deserialising KEM ciphertext: %w", err)
	}
	kemCT := &KEMCiphertext{Inner: kemInner, Bytes: ctBytes}

	ss := kem.KEMDecaps(ek, dk, kemCT)

	// Parse nonce
	if offset+12 > len(data) {
		return fmt.Errorf("truncated nonce")
	}
	nonce := data[offset : offset+12]
	offset += 12

	// Parse encrypted payload length
	if offset+8 > len(data) {
		return fmt.Errorf("truncated payload header")
	}
	encLen := int(binary.LittleEndian.Uint64(data[offset:]))
	offset += 8
	if offset+encLen > len(data) {
		return fmt.Errorf("truncated payload")
	}
	encrypted := data[offset : offset+encLen]

	// AES-256-GCM decrypt
	block, err := aes.NewCipher(ss[:])
	if err != nil {
		return fmt.Errorf("AES init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("GCM init: %w", err)
	}
	plaintext, err := gcm.Open(nil, nonce, encrypted, nil)
	if err != nil {
		return fmt.Errorf("decryption failed — wrong key or corrupted file")
	}

	if err := os.WriteFile(outputPath, plaintext, 0644); err != nil {
		return fmt.Errorf("writing output: %w", err)
	}
	os.Remove(inputPath)
	return nil
}
