package varsig

import (
	"encoding/binary"
	"fmt"
	"io"
)

// Prefix is the value for the varsig's varuint prefix byte.
const Prefix = uint64(0x34)

// Hash is the value that specifies the hash algorithm
// that's used to reduce the signed content
type Hash uint64

// Constant values that allow Varsig implementations to specify how
// the payload content is hashed before the signature is generated.
const (
	HashUnspecified Hash = 0x00

	HashSha2_224 = Hash(0x1013)
	HashSha2_256 = Hash(0x12)
	HashSha2_384 = Hash(0x20)
	HashSha2_512 = Hash(0x13)

	HashSha3_224 = Hash(0x17)
	HashSha3_256 = Hash(0x16)
	HashSha3_384 = Hash(0x15)
	HashSha3_512 = Hash(0x14)

	HashSha512_224 = Hash(0x1014)
	HashSha512_256 = Hash(0x1015)

	HashBlake2s_256 = Hash(0xb260)
	HashBlake2b_256 = Hash(0xb220)
	HashBlake2b_384 = Hash(0xb230)
	HashBlake2b_512 = Hash(0xb240)

	HashShake_256 = Hash(0x19)

	HashKeccak_256 = Hash(0x1b)
	HashKeccak_512 = Hash(0x1d)

	// You should likely not use those:
	HashRipemd_160 = Hash(0x1053)
	HashMd4        = Hash(0xd4)
	HashMd5        = Hash(0xd5)
	HashSha1       = Hash(0x11)
)

// hashes are all the supported hash algorithms, with their multicodec name.
// See https://github.com/multiformats/multicodec/blob/master/table.csv
var hashes = []struct {
	hash Hash
	name string
}{
	{HashSha2_224, "sha2-224"},
	{HashSha2_256, "sha2-256"},
	{HashSha2_384, "sha2-384"},
	{HashSha2_512, "sha2-512"},
	{HashSha3_224, "sha3-224"},
	{HashSha3_256, "sha3-256"},
	{HashSha3_384, "sha3-384"},
	{HashSha3_512, "sha3-512"},
	{HashSha512_224, "sha2-512-224"},
	{HashSha512_256, "sha2-512-256"},
	{HashBlake2s_256, "blake2s-256"},
	{HashBlake2b_256, "blake2b-256"},
	{HashBlake2b_384, "blake2b-384"},
	{HashBlake2b_512, "blake2b-512"},
	{HashShake_256, "shake-256"},
	{HashKeccak_256, "keccak-256"},
	{HashKeccak_512, "keccak-512"},
	{HashRipemd_160, "ripemd-160"},
	{HashMd4, "md4"},
	{HashMd5, "md5"},
	{HashSha1, "sha1"},
}

// Hashes returns all the hash algorithms that can be decoded, in no
// particular order. HashUnspecified is not one of them.
func Hashes() []Hash {
	res := make([]Hash, len(hashes))
	for i, known := range hashes {
		res[i] = known.hash
	}

	return res
}

// String returns the multicodec name of the hash algorithm (e.g.
// "sha2-256"), or its numerical value if it's not a known one.
func (h Hash) String() string {
	if h == HashUnspecified {
		return "unspecified"
	}

	for _, known := range hashes {
		if known.hash == h {
			return known.name
		}
	}

	return fmt.Sprintf("Hash(%#x)", uint64(h))
}

// DecodeHashAlgorithm reads and validates the expected hash algorithm
// (for varsig types include a variable hash algorithm.)
func DecodeHashAlgorithm(r io.ByteReader) (Hash, error) {
	u, err := binary.ReadUvarint(r)
	if err != nil {
		return HashUnspecified, fmt.Errorf("%w: %w", ErrUnknownHash, err)
	}

	h := Hash(u)

	for _, known := range hashes {
		if known.hash == h {
			return h, nil
		}
	}

	return HashUnspecified, fmt.Errorf("%w: %x", ErrUnknownHash, u)
}

// PayloadEncoding specifies the encoding of the data being (hashed and)
// signed.  A canonical representation of the data is required to produce
// consistent hashes and signatures.
type PayloadEncoding int

// Constant values that allow Varsig implementations to specify how the
// payload content is encoded before being hashed.
const (
	PayloadEncodingUnspecified = PayloadEncoding(iota)
	PayloadEncodingVerbatim
	PayloadEncodingDAGPB
	PayloadEncodingDAGCBOR
	PayloadEncodingDAGJSON
	PayloadEncodingEIP191Raw
	PayloadEncodingEIP191Cbor
	PayloadEncodingJWT
)

const (
	encodingSegmentVerbatim = uint64(0x5f)
	encodingSegmentDAGPB    = uint64(0x70)
	encodingSegmentDAGCBOR  = uint64(0x71)
	encodingSegmentDAGJSON  = uint64(0x0129)
	encodingSegmentEIP191   = uint64(0xd191)
	encodingSegmentJWT      = uint64(0x6a77)
)

// DecodePayloadEncoding reads and validates the expected canonical payload
// encoding of the data to be signed.
func DecodePayloadEncoding(r io.ByteReader) (PayloadEncoding, error) {
	seg1, err := binary.ReadUvarint(r)
	if err != nil {
		return PayloadEncodingUnspecified, fmt.Errorf("%w: %w", ErrUnsupportedPayloadEncoding, err)
	}

	switch seg1 {
	case encodingSegmentVerbatim:
		return PayloadEncodingVerbatim, nil
	case encodingSegmentDAGCBOR:
		return PayloadEncodingDAGCBOR, nil
	case encodingSegmentDAGJSON:
		return PayloadEncodingDAGJSON, nil
	case encodingSegmentEIP191:
		seg2, err := binary.ReadUvarint(r)
		if err != nil {
			return PayloadEncodingUnspecified, fmt.Errorf("%w: incomplete EIP191 encoding: %w", ErrUnsupportedPayloadEncoding, err)
		}
		switch seg2 {
		case encodingSegmentVerbatim:
			return PayloadEncodingEIP191Raw, nil
		case encodingSegmentDAGCBOR:
			return PayloadEncodingEIP191Cbor, nil
		default:
			return PayloadEncodingUnspecified, fmt.Errorf("%w: encoding=%x+%x", ErrUnsupportedPayloadEncoding, seg1, seg2)
		}
	default:
		return PayloadEncodingUnspecified, fmt.Errorf("%w: encoding=%x", ErrUnsupportedPayloadEncoding, seg1)
	}
}

// EncodePayloadEncoding returns the PayloadEncoding as serialized bytes.
// If enc is not a valid PayloadEncoding, this function will panic.
func EncodePayloadEncoding(enc PayloadEncoding) []byte {
	res := make([]byte, 0, 8)
	switch enc {
	case PayloadEncodingVerbatim:
		res = binary.AppendUvarint(res, encodingSegmentVerbatim)
	case PayloadEncodingDAGPB:
		res = binary.AppendUvarint(res, encodingSegmentDAGPB)
	case PayloadEncodingDAGCBOR:
		res = binary.AppendUvarint(res, encodingSegmentDAGCBOR)
	case PayloadEncodingDAGJSON:
		res = binary.AppendUvarint(res, encodingSegmentDAGJSON)
	case PayloadEncodingEIP191Raw:
		res = binary.AppendUvarint(res, encodingSegmentEIP191)
		res = binary.AppendUvarint(res, encodingSegmentVerbatim)
	case PayloadEncodingEIP191Cbor:
		res = binary.AppendUvarint(res, encodingSegmentEIP191)
		res = binary.AppendUvarint(res, encodingSegmentDAGCBOR)
	case PayloadEncodingJWT:
		res = binary.AppendUvarint(res, encodingSegmentJWT)
	default:
		panic(fmt.Sprintf("invalid encoding: %v", enc))
	}

	return res
}

// Algorithm is (usually) the value representing the public key type of
// the algorithm used to create the signature.
//
// There is no set list of constants here, nor is there a decode function
// as the author of an implementation should include the constant with the
// implementation, and the decoding is handled by the Handler, which uses
// the Algorithm to choose the correct implementation.  Also note that
// some of the Algorithm values for a specific implementation have
// changed between varsig v0 and v1, so it's possible to have more than one
// constant defined per implementation.
type Algorithm uint64
