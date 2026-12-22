package intel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Signatures use the minisign file format with the "Ed" algorithm (pure
// Ed25519 over the file, what "minisign -S -l" writes), so lists signed here
// verify with "minisign -V" and vice versa. The prehashed "ED" variant is not
// accepted: it needs BLAKE2b, which Gunter does not ship.

// PublicKey is a minisign Ed25519 public key.
type PublicKey struct {
	ID  [8]byte
	Key ed25519.PublicKey
}

// IDString is the key id as minisign prints it (hex, most significant first).
func (k PublicKey) IDString() string { return idString(k.ID) }

func idString(id [8]byte) string {
	return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(id[:]))
}

func decodeLine(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(s))
}

// lines returns the non-empty lines of s.
func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// ParsePublicKey reads a minisign public key: either the file (comment line
// plus key line) or the key line alone.
func ParsePublicKey(text string) (PublicKey, error) {
	ls := lines(text)
	if len(ls) == 0 {
		return PublicKey{}, errors.New("empty public key")
	}
	line := ls[len(ls)-1]
	if len(ls) > 2 || (len(ls) == 2 && !strings.HasPrefix(ls[0], "untrusted comment:")) {
		return PublicKey{}, errors.New("invalid public key file")
	}
	b, err := decodeLine(line)
	if err != nil || len(b) != 2+8+32 || string(b[:2]) != "Ed" {
		return PublicKey{}, errors.New("invalid Ed25519 minisign public key")
	}
	var k PublicKey
	copy(k.ID[:], b[2:10])
	k.Key = ed25519.PublicKey(append([]byte(nil), b[10:]...))
	return k, nil
}

// ParsePublicKeys reads several keys, one per block (blank line or
// "untrusted comment:" separated).
func ParsePublicKeys(text string) ([]PublicKey, error) {
	var keys []PublicKey
	for _, l := range lines(text) {
		if strings.HasPrefix(l, "untrusted comment:") || strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		k, err := ParsePublicKey(l)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// Verify checks a minisign signature of msg against the trusted keys and
// returns the trusted comment.
func Verify(keys []PublicKey, msg []byte, sigText string) (string, error) {
	ls := lines(sigText)
	if len(ls) != 4 || !strings.HasPrefix(ls[0], "untrusted comment:") || !strings.HasPrefix(ls[2], "trusted comment: ") {
		return "", errors.New("invalid signature file")
	}
	sig, err := decodeLine(ls[1])
	if err != nil || len(sig) != 2+8+64 {
		return "", errors.New("invalid signature")
	}
	switch string(sig[:2]) {
	case "Ed":
	case "ED":
		return "", errors.New("prehashed (ED) minisign signatures are not supported: sign with minisign -l")
	default:
		return "", errors.New("unknown signature algorithm")
	}
	var id [8]byte
	copy(id[:], sig[2:10])
	var key *PublicKey
	for i := range keys {
		if keys[i].ID == id {
			key = &keys[i]
		}
	}
	if key == nil {
		return "", fmt.Errorf("signed with unknown key %s", idString(id))
	}
	if !ed25519.Verify(key.Key, msg, sig[10:]) {
		return "", errors.New("signature does not match the list")
	}
	trusted := strings.TrimPrefix(ls[2], "trusted comment: ")
	global, err := decodeLine(ls[3])
	if err != nil || len(global) != 64 {
		return "", errors.New("invalid global signature")
	}
	if !ed25519.Verify(key.Key, append(append([]byte(nil), sig[10:]...), trusted...), global) {
		return "", errors.New("trusted comment signature does not match")
	}
	return trusted, nil
}

// SecretKey is Gunter's own signing key file format (not minisign's, which
// is encrypted with scrypt). Keep it offline.
type SecretKey struct {
	ID   [8]byte
	Priv ed25519.PrivateKey
}

// GenerateKey returns a new key pair as file contents.
func GenerateKey() (pubText, secText string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", "", err
	}
	pk := append(append([]byte("Ed"), id[:]...), pub...)
	sk := append(append([]byte("Ed"), id[:]...), priv.Seed()...)
	ids := idString(id)
	pubText = "untrusted comment: minisign public key " + ids + "\n" + base64.StdEncoding.EncodeToString(pk) + "\n"
	secText = "untrusted comment: gunter-intel secret key " + ids + " (keep offline)\n" + base64.StdEncoding.EncodeToString(sk) + "\n"
	return pubText, secText, nil
}

// ParseSecretKey reads a key written by GenerateKey.
func ParseSecretKey(text string) (SecretKey, error) {
	ls := lines(text)
	if len(ls) == 0 {
		return SecretKey{}, errors.New("empty secret key")
	}
	b, err := decodeLine(ls[len(ls)-1])
	if err != nil || len(b) != 2+8+32 || string(b[:2]) != "Ed" {
		return SecretKey{}, errors.New("invalid secret key")
	}
	var k SecretKey
	copy(k.ID[:], b[2:10])
	k.Priv = ed25519.NewKeyFromSeed(b[10:])
	return k, nil
}

// Sign returns a minisign "Ed" signature file for msg.
func Sign(k SecretKey, msg []byte, trustedComment string) string {
	if strings.ContainsAny(trustedComment, "\r\n") {
		trustedComment = strings.NewReplacer("\r", " ", "\n", " ").Replace(trustedComment)
	}
	sig := ed25519.Sign(k.Priv, msg)
	global := ed25519.Sign(k.Priv, append(append([]byte(nil), sig...), trustedComment...))
	var buf bytes.Buffer
	buf.WriteString("untrusted comment: signature from gunter-intel key " + idString(k.ID) + "\n")
	buf.WriteString(base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), k.ID[:]...), sig...)) + "\n")
	buf.WriteString("trusted comment: " + trustedComment + "\n")
	buf.WriteString(base64.StdEncoding.EncodeToString(global) + "\n")
	return buf.String()
}
