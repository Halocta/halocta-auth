package tacacs

import (
	"crypto/md5"
	"encoding/binary"
)

// padBlockLen is the size of one MD5 digest, i.e. one pad block.
const padBlockLen = md5.Size

// obfuscationPad derives the MD5 pseudo-pad used by TACACS+ body
// obfuscation. The first block hashes the framing bytes; every later
// block chains the previous digest AND repeats the framing bytes:
//
//	pad_1 = MD5(session_id || key || version || seq_no)
//	pad_i = MD5(session_id || key || version || seq_no || pad_{i-1})
//
// Verified byte-for-byte against a Cisco IOS capture (see
// TestObfuscationPadCiscoCapture): block 1 matches RFC 8907 §4.5, but
// IOS (like the classic tac_plus) re-includes version and seq_no in the
// chained blocks, which the RFC's prose omits.
func obfuscationPad(sessionID uint32, key []byte, version, seqNo byte, n int) []byte {
	pad := make([]byte, 0, ((n+padBlockLen-1)/padBlockLen)*padBlockLen)
	var sid [4]byte
	binary.BigEndian.PutUint32(sid[:], sessionID)
	prev := []byte{}
	for len(pad) < n {
		h := md5.New()
		h.Write(sid[:])
		h.Write(key)
		h.Write([]byte{version, seqNo})
		h.Write(prev)
		pad = h.Sum(pad)
		prev = pad[len(pad)-padBlockLen:]
	}
	return pad[:n]
}

// applyPad XORs body in place with the obfuscation pad. An empty key means
// cleartext mode (RFC 8907 permits it; production configuration always sets
// a key) and leaves the body untouched.
func applyPad(body []byte, sessionID uint32, key []byte, version, seqNo byte) {
	if len(key) == 0 || len(body) == 0 {
		return
	}
	pad := obfuscationPad(sessionID, key, version, seqNo, len(body))
	for i := range body {
		body[i] ^= pad[i]
	}
}

// Obfuscate returns a copy of body obfuscated with the shared key.
func Obfuscate(body []byte, sessionID uint32, key []byte, version, seqNo byte) []byte {
	out := make([]byte, len(body))
	copy(out, body)
	applyPad(out, sessionID, key, version, seqNo)
	return out
}

// Deobfuscate returns a cleartext copy of an obfuscated body. XOR with the
// same pad reverses the transformation.
func Deobfuscate(body []byte, sessionID uint32, key []byte, version, seqNo byte) []byte {
	return Obfuscate(body, sessionID, key, version, seqNo)
}
