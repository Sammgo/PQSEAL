package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/tuneinsight/lattigo/v5/ring"
)

const (
	SchemeIDModuleLWE = byte(0x01)
	SchemeIDRingLWR   = byte(0x02)
)

var pubMagic = [6]byte{'P', 'Q', 'P', 'U', 'B', 0x01}
var secMagic = [6]byte{'P', 'Q', 'S', 'E', 'C', 0x01}

// rebuildScheme reconstructs a PKE scheme and the full KEM stack from params.
func rebuildScheme(params Parameters, schemeID byte) (PKEScheme, *FOTransform, *KEM, error) {
	var (
		pke PKEScheme
		err error
	)
	switch schemeID {
	case SchemeIDModuleLWE:
		pke, err = NewModuleLWEScheme(params)
	case SchemeIDRingLWR:
		pke, err = NewRingLWRScheme(params)
	default:
		return nil, nil, nil, fmt.Errorf("unknown scheme ID 0x%02x", schemeID)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	fo := NewFOTransform(pke)
	kem := NewKEM(fo)
	return pke, fo, kem, nil
}

// ringFromScheme extracts the ring.Ring from any PKEScheme.
func ringFromScheme(pke PKEScheme) *ring.Ring {
	switch s := pke.(type) {
	case *ModuleLWEScheme:
		return s.ring
	case *RingLWRScheme:
		return s.ring
	}
	return nil
}

// low-level binary helpers 

func writeParams(w io.Writer, schemeID byte, params Parameters) error {
	if _, err := w.Write([]byte{schemeID}); err != nil {
		return err
	}
	js, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if err := binary.Write(w, binary.LittleEndian, uint32(len(js))); err != nil {
		return err
	}
	_, err = w.Write(js)
	return err
}

func readParams(r io.Reader) (Parameters, byte, error) {
	var id [1]byte
	if _, err := io.ReadFull(r, id[:]); err != nil {
		return Parameters{}, 0, err
	}
	var plen uint32
	if err := binary.Read(r, binary.LittleEndian, &plen); err != nil {
		return Parameters{}, 0, err
	}
	js := make([]byte, plen)
	if _, err := io.ReadFull(r, js); err != nil {
		return Parameters{}, 0, err
	}
	var p Parameters
	if err := json.Unmarshal(js, &p); err != nil {
		return Parameters{}, 0, err
	}
	return p, id[0], nil
}

func writePolySliceBin(w io.Writer, polys []*ring.Poly) error {
	if err := binary.Write(w, binary.LittleEndian, uint32(len(polys))); err != nil {
		return err
	}
	for _, poly := range polys {
		coeffs := poly.Coeffs[0]
		if err := binary.Write(w, binary.LittleEndian, uint32(len(coeffs))); err != nil {
			return err
		}
		for _, c := range coeffs {
			if err := binary.Write(w, binary.LittleEndian, c); err != nil {
				return err
			}
		}
	}
	return nil
}

func readPolySliceBin(r io.Reader, rng *ring.Ring) ([]*ring.Poly, error) {
	var count uint32
	if err := binary.Read(r, binary.LittleEndian, &count); err != nil {
		return nil, err
	}
	polys := make([]*ring.Poly, count)
	for i := range polys {
		var n uint32
		if err := binary.Read(r, binary.LittleEndian, &n); err != nil {
			return nil, err
		}
		p := rng.NewPoly()
		for j := uint32(0); j < n; j++ {
			if err := binary.Read(r, binary.LittleEndian, &p.Coeffs[0][j]); err != nil {
				return nil, err
			}
		}
		polys[i] = &p
	}
	return polys, nil
}

// Public key I/O 

// SavePublicKey writes ek to a file at path with a magic header.
func SavePublicKey(path string, ek *KEMEncapsulationKey, schemeID byte) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("creating public key file: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(pubMagic[:]); err != nil {
		return err
	}
	if err := writeParams(f, schemeID, ek.PKE.Params); err != nil {
		return err
	}
	if err := writePolySliceBin(f, ek.PKE.A); err != nil {
		return err
	}
	return writePolySliceBin(f, ek.PKE.B)
}

// LoadPublicKey reads a public key file and returns the encapsulation key
// along with a fully reconstructed KEM ready for encapsulation or decapsulation.
func LoadPublicKey(path string) (*KEMEncapsulationKey, *KEM, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("opening public key: %w", err)
	}
	defer f.Close()

	var magic [6]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return nil, nil, err
	}
	if magic != pubMagic {
		return nil, nil, fmt.Errorf("not a pqseal public key file")
	}

	params, schemeID, err := readParams(f)
	if err != nil {
		return nil, nil, fmt.Errorf("reading params: %w", err)
	}

	pke, _, kem, err := rebuildScheme(params, schemeID)
	if err != nil {
		return nil, nil, err
	}
	rng := ringFromScheme(pke)

	aPolys, err := readPolySliceBin(f, rng)
	if err != nil {
		return nil, nil, fmt.Errorf("reading A: %w", err)
	}
	bPolys, err := readPolySliceBin(f, rng)
	if err != nil {
		return nil, nil, fmt.Errorf("reading B: %w", err)
	}

	pk := &PublicKey{A: aPolys, B: bPolys, Params: params, Ring: rng}
	return &KEMEncapsulationKey{PKE: pk}, kem, nil
}

//  Secret key I/O 

// SaveSecretKey writes dk to a file at path.
func SaveSecretKey(path string, dk *KEMDecapsulationKey, schemeID byte) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("creating secret key file: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(secMagic[:]); err != nil {
		return err
	}
	if err := writeParams(f, schemeID, dk.PKE.Params); err != nil {
		return err
	}
	return writePolySliceBin(f, dk.PKE.S)
}

// LoadSecretKey reads a secret key file and returns the decapsulation key.
func LoadSecretKey(path string) (*KEMDecapsulationKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening secret key: %w", err)
	}
	defer f.Close()

	var magic [6]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return nil, err
	}
	if magic != secMagic {
		return nil, fmt.Errorf("not a pqseal secret key file")
	}

	params, schemeID, err := readParams(f)
	if err != nil {
		return nil, fmt.Errorf("reading params: %w", err)
	}

	pke, _, _, err := rebuildScheme(params, schemeID)
	if err != nil {
		return nil, err
	}
	rng := ringFromScheme(pke)

	sPolys, err := readPolySliceBin(f, rng)
	if err != nil {
		return nil, fmt.Errorf("reading S: %w", err)
	}

	sk := &SecretKey{S: sPolys, Params: params, Ring: rng}
	dk := &KEMDecapsulationKey{PKE: sk, SKBytes: SerializeSecretKey(sk)}
	return dk, nil
}

//  Ciphertext deserialisation 
// DeserializeCiphertext is the inverse of SerializeCiphertext (fo.go).
// Layout: [u32 c0Count][u32 c1Count][c0Count * N * 8 bytes][c1Count * N * 8 bytes]
func DeserializeCiphertext(data []byte, params Parameters, rng *ring.Ring) (*Ciphertext, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("ciphertext too short (%d bytes)", len(data))
	}
	c0Count := int(binary.LittleEndian.Uint32(data[0:4]))
	c1Count := int(binary.LittleEndian.Uint32(data[4:8]))
	n := params.N
	want := 8 + (c0Count+c1Count)*n*8
	if len(data) < want {
		return nil, fmt.Errorf("ciphertext truncated: need %d bytes, have %d", want, len(data))
	}

	offset := 8
	readPoly := func() *ring.Poly {
		p := rng.NewPoly()
		for j := 0; j < n; j++ {
			p.Coeffs[0][j] = binary.LittleEndian.Uint64(data[offset:])
			offset += 8
		}
		return &p
	}

	c0 := make([]*ring.Poly, c0Count)
	for i := range c0 {
		c0[i] = readPoly()
	}
	c1 := make([]*ring.Poly, c1Count)
	for i := range c1 {
		c1[i] = readPoly()
	}
	return &Ciphertext{C0: c0, C1: c1, Params: params}, nil
}
