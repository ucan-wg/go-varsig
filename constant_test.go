package varsig_test

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ucan-wg/go-varsig"
)

func TestDecodeHashAlgorithm(t *testing.T) {
	t.Parallel()

	t.Run("passes", func(t *testing.T) {
		t.Parallel()

		hashAlg, err := varsig.DecodeHashAlgorithm(bytes.NewReader([]byte{0x12}))
		require.NoError(t, err)
		require.Equal(t, varsig.HashSha2_256, hashAlg)
	})

	t.Run("fails - truncated varsig (no bytes)", func(t *testing.T) {
		t.Parallel()

		hashAlg, err := varsig.DecodeHashAlgorithm(bytes.NewReader([]byte{}))
		require.ErrorIs(t, err, varsig.ErrUnknownHash)
		require.ErrorIs(t, err, io.EOF)
		require.Equal(t, varsig.HashUnspecified, hashAlg)
	})

	t.Run("fails - unknown hash algorithm", func(t *testing.T) {
		t.Parallel()

		hashAlg, err := varsig.DecodeHashAlgorithm(bytes.NewReader([]byte{0x42}))
		require.ErrorIs(t, err, varsig.ErrUnknownHash)
		require.ErrorContains(t, err, ": 42")
		require.Equal(t, varsig.HashUnspecified, hashAlg)
	})
}

func TestHashes(t *testing.T) {
	t.Parallel()

	hashes := varsig.Hashes()
	require.Len(t, hashes, 21)
	require.NotContains(t, hashes, varsig.HashUnspecified)

	names := make(map[string]struct{})
	for _, hash := range hashes {
		decoded, err := varsig.DecodeHashAlgorithm(bytes.NewReader(binary.AppendUvarint(nil, uint64(hash))))
		require.NoError(t, err)
		require.Equal(t, hash, decoded)

		require.NotContains(t, hash.String(), "Hash(")
		names[hash.String()] = struct{}{}
	}
	require.Len(t, names, len(hashes), "names must be unique")

	// The caller owns the result.
	hashes[0] = varsig.HashUnspecified
	require.NotContains(t, varsig.Hashes(), varsig.HashUnspecified)
}

func TestHashString(t *testing.T) {
	t.Parallel()

	require.Equal(t, "sha2-256", varsig.HashSha2_256.String())
	require.Equal(t, "sha2-512-256", varsig.HashSha512_256.String())
	require.Equal(t, "shake-256", varsig.HashShake_256.String())
	require.Equal(t, "unspecified", varsig.HashUnspecified.String())
	require.Equal(t, "Hash(0x42)", varsig.Hash(0x42).String())
}

func BenchmarkDecodeHashAlgorithm(b *testing.B) {
	b.ReportAllocs()
	data := []byte{0x12}
	for i := 0; i < b.N; i++ {
		_, _ = varsig.DecodeHashAlgorithm(bytes.NewReader(data))
	}
}

func TestDecodePayloadEncoding(t *testing.T) {
	t.Parallel()

	t.Run("passes", func(t *testing.T) {
		t.Parallel()

		t.Run("v1", func(t *testing.T) {
			t.Parallel()

			payEnc, err := varsig.DecodePayloadEncoding(bytes.NewReader([]byte{0x5f}))
			require.NoError(t, err)
			require.Equal(t, varsig.PayloadEncodingVerbatim, payEnc)
		})
	})

	t.Run("fails", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name string
			data []byte
			err  error
		}{
			{
				name: "unsupported encoding",
				data: []byte{0x6a, 0x77}, // JWT
				err:  varsig.ErrUnsupportedPayloadEncoding,
			},
		}

		for _, tt := range tests {
			tt := tt
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				r := bytes.NewReader(tt.data)
				_, err := varsig.DecodePayloadEncoding(r)
				require.ErrorIs(t, err, tt.err)
			})
		}
	})
}

func BenchmarkDecodePayloadEncoding(b *testing.B) {
	b.ReportAllocs()
	data := []byte{0x5f}
	for i := 0; i < b.N; i++ {
		_, _ = varsig.DecodePayloadEncoding(bytes.NewReader(data))
	}
}
