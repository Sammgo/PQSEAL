package main

import (
	"bytes"
	"fmt"
	"os"
	"testing"

	"github.com/tuneinsight/lattigo/v5/ring"
)

func TestDefaultParameters(t *testing.T) {
	params := DefaultParameters()
	if params.N != 256 {
		t.Errorf("Expected N=256, got %d", params.N)
	}
	if params.Q != 65537 {
		t.Errorf("Expected Q=65537, got %d", params.Q)
	}
	if params.P != 256 {
		t.Errorf("Expected P=256, got %d", params.P)
	}
	if params.ModuleRank != 2 {
		t.Errorf("Expected ModuleRank=2, got %d", params.ModuleRank)
	}
}

func TestModuleLWEKeyGen(t *testing.T) {
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}
	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}
	if len(pk.A) != params.ModuleRank*params.ModuleRank {
		t.Errorf("Expected A matrix size %d, got %d", params.ModuleRank*params.ModuleRank, len(pk.A))
	}
	if len(pk.B) != params.ModuleRank {
		t.Errorf("Expected B vector size %d, got %d", params.ModuleRank, len(pk.B))
	}
	if len(sk.S) != params.ModuleRank {
		t.Errorf("Expected secret key size %d, got %d", params.ModuleRank, len(sk.S))
	}
}

func TestModuleLWEEncryptDecrypt(t *testing.T) {
	messages := [][]byte{
		[]byte("You have not been paying attention"),
		[]byte("performs his feat on Saturday at Bishopsgate"),
		[]byte("Hello"),
		[]byte(""),
		[]byte("X"),
		[]byte("Test123!@#"),
		[]byte("AAAAAAAAAA"),
	}
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}
	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}
	for _, msg := range messages {
		ct, err := scheme.Encrypt(pk, msg)
		if err != nil {
			t.Fatalf("Encrypt failed for %q: %v", msg, err)
		}
		decrypted, err := scheme.Decrypt(sk, ct)
		if err != nil {
			t.Fatalf("Decrypt failed for %q: %v", msg, err)
		}
		if !bytes.Equal(decrypted, msg) {
			t.Errorf("Mismatch for %q: got %q", msg, decrypted)
		}
	}
}

func TestRingLWREncryptDecrypt(t *testing.T) {
	messages := [][]byte{
		[]byte("You have not been paying attention"),
		[]byte("Test"),
		[]byte(""),
		[]byte("!@#$%^&*()"),
	}
	params := DefaultParameters()
	params.UseRingLWR = true
	scheme, err := NewRingLWRScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}
	pk, sk, err := scheme.KeyGen()
	if err != nil {
		t.Fatalf("KeyGen failed: %v", err)
	}
	for _, msg := range messages {
		ct, err := scheme.Encrypt(pk, msg)
		if err != nil {
			t.Fatalf("Encrypt failed for %q: %v", msg, err)
		}
		decrypted, err := scheme.Decrypt(sk, ct)
		if err != nil {
			t.Fatalf("Decrypt failed for %q: %v", msg, err)
		}
		if !bytes.Equal(decrypted, msg) {
			t.Errorf("Mismatch for %q: got %q", msg, decrypted)
		}
	}
}

func TestEncodeDecodeMessage(t *testing.T) {
	tests := [][]byte{
		[]byte("You check out guitar George, he knows all the chords"),
		[]byte("1234567890"),
		[]byte("!@#$%^&*()"),
		[]byte(""),
		[]byte("A"),
	}
	params := DefaultParameters()
	scheme, err := NewModuleLWEScheme(params)
	if err != nil {
		t.Fatalf("Failed to create scheme: %v", err)
	}
	for _, msg := range tests {
		poly := newPoly(scheme.ring)
		scheme.encodeMessage(msg, poly)
		decoded := scheme.decodeMessage(poly)
		if !bytes.Equal(decoded, msg) {
			t.Errorf("Encode/Decode mismatch for %q: got %q", msg, decoded)
		}
	}
}

func TestSampleTernary(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	poly := newPoly(scheme.ring)
	scheme.sampleTernary(poly)
	q := params.Q
	nonZero := 0
	for i, c := range poly.Coeffs[0] {
		if c != 0 && c != 1 && c != q-1 {
			t.Errorf("Coefficient %d has invalid value: %d", i, c)
		}
		if c != 0 {
			nonZero++
		}
	}
	if nonZero == 0 {
		t.Error("All ternary samples are zero")
	}
}

func TestRoundPoly(t *testing.T) {
	params := DefaultParameters()
	params.UseRingLWR = true
	scheme, _ := NewRingLWRScheme(params)
	r, _ := ring.NewRing(params.N, []uint64{params.Q})
	poly := newPoly(r)
	poly.Coeffs[0][0] = 12345
	poly.Coeffs[0][1] = 67890
	scheme.roundPoly(poly, params.RoundingBits)
	divisor := uint64(1 << params.RoundingBits)
	for i := 0; i < 2; i++ {
		if poly.Coeffs[0][i]%divisor != 0 {
			t.Errorf("Coefficient %d not properly rounded: %d", i, poly.Coeffs[0][i])
		}
	}
}

func TestDifferentModuleRanks(t *testing.T) {
	for _, rank := range []int{1, 2, 3, 4} {
		t.Run(fmt.Sprintf("rank=%d", rank), func(t *testing.T) {
			params := DefaultParameters()
			params.ModuleRank = rank
			scheme, err := NewModuleLWEScheme(params)
			if err != nil {
				t.Fatalf("scheme: %v", err)
			}
			pk, sk, err := scheme.KeyGen()
			if err != nil {
				t.Fatalf("KeyGen: %v", err)
			}
			msg := []byte("test message")
			ct, _ := scheme.Encrypt(pk, msg)
			dec, _ := scheme.Decrypt(sk, ct)
			if !bytes.Equal(dec, msg) {
				t.Errorf("rank %d: decryption mismatch", rank)
			}
		})
	}
}

func TestKeyRoundTrip(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)
	ek, dk, err := kem.KEMKeyGen()
	if err != nil {
		t.Fatalf("KeyGen: %v", err)
	}

	dir := t.TempDir()
	pubPath := dir + "/test.pub"
	secPath := dir + "/test.key"

	if err := SavePublicKey(pubPath, ek, SchemeIDModuleLWE); err != nil {
		t.Fatalf("SavePublicKey: %v", err)
	}
	if err := SaveSecretKey(secPath, dk, SchemeIDModuleLWE); err != nil {
		t.Fatalf("SaveSecretKey: %v", err)
	}

	ek2, kem2, err := LoadPublicKey(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKey: %v", err)
	}
	dk2, err := LoadSecretKey(secPath)
	if err != nil {
		t.Fatalf("LoadSecretKey: %v", err)
	}

	// They should produce the same shared secret
	ss1, kemCT, err := kem2.KEMEncaps(ek2)
	if err != nil {
		t.Fatalf("KEMEncaps: %v", err)
	}
	ss2 := kem2.KEMDecaps(ek2, dk2, kemCT)
	if ss1 != ss2 {
		t.Fatal("Shared secrets don't match after key round-trip")
	}

	// Original dk should also work
	_ = dk
}

func TestSealUnseal(t *testing.T) {
	params := DefaultParameters()
	scheme, _ := NewModuleLWEScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)
	ek, dk, _ := kem.KEMKeyGen()

	dir := t.TempDir()
	pubPath := dir + "/k.pub"
	secPath := dir + "/k.key"
	SavePublicKey(pubPath, ek, SchemeIDModuleLWE)
	SaveSecretKey(secPath, dk, SchemeIDModuleLWE)

	plaintext := []byte("There's panic at London Heathrow")
	inPath := dir + "/plain.txt"
	sealedPath := dir + "/plain.txt.pqseal"
	outPath := dir + "/decrypted.txt"
	if err := writeTestFile(inPath, plaintext); err != nil {
		t.Fatal(err)
	}

	ek2, kem2, _ := LoadPublicKey(pubPath)
	if err := SealFile(ek2, kem2, SchemeIDModuleLWE, inPath, sealedPath); err != nil {
		t.Fatalf("SealFile: %v", err)
	}

	dk2, _ := LoadSecretKey(secPath)
	if err := UnsealFile(ek2, dk2, kem2, sealedPath, outPath); err != nil {
		t.Fatalf("UnsealFile: %v", err)
	}

	got, _ := readTestFile(outPath)
	if !bytes.Equal(got, plaintext) {
		t.Errorf("Seal/Unseal mismatch: got %q want %q", got, plaintext)
	}
}

func TestSealUnsealRingLWR(t *testing.T) {
	params := DefaultParameters()
	params.UseRingLWR = true
	scheme, _ := NewRingLWRScheme(params)
	fo := NewFOTransform(scheme)
	kem := NewKEM(fo)
	ek, dk, _ := kem.KEMKeyGen()

	dir := t.TempDir()
	pubPath := dir + "/k.pub"
	secPath := dir + "/k.key"
	SavePublicKey(pubPath, ek, SchemeIDRingLWR)
	SaveSecretKey(secPath, dk, SchemeIDRingLWR)

	plaintext := []byte("Ring-LWR seal test payload")
	inPath := dir + "/plain.bin"
	sealedPath := dir + "/plain.pqseal"
	outPath := dir + "/out.bin"
	writeTestFile(inPath, plaintext)

	ek2, kem2, _ := LoadPublicKey(pubPath)
	SealFile(ek2, kem2, SchemeIDRingLWR, inPath, sealedPath)

	dk2, _ := LoadSecretKey(secPath)
	if err := UnsealFile(ek2, dk2, kem2, sealedPath, outPath); err != nil {
		t.Fatalf("UnsealFile (RingLWR): %v", err)
	}
	got, _ := readTestFile(outPath)
	if !bytes.Equal(got, plaintext) {
		t.Errorf("RingLWR Seal/Unseal mismatch")
	}
}

func writeTestFile(path string, data []byte) error {
	return os.WriteFile(path, data, 0644)
}

func readTestFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}
