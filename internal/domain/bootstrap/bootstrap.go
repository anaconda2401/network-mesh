package bootstrap

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"network/internal/domain"
	"network/internal/domain/mesh"
)

// QRPayload is the compact public bootstrap descriptor rendered as a QR code by an unconfigured browser.
type QRPayload struct {
	BootstrapWSSURL  string `json:"bootstrap_wss_url"`
	UUIDTopic        string `json:"uuid_topic"`
	BrowserX25519Pub []byte `json:"browser_x25519_pub"`
	BrowserWGPub     []byte `json:"browser_wg_pub"`
	ExpiresAt        int64  `json:"expires_at"`
}

// HandoverPacket is the encrypted payload sent from the mobile approver to the browser over the ephemeral topic.
type HandoverPacket struct {
	PrivateWSSURL string             `json:"private_wss_url"`
	Username      string             `json:"username,omitempty"`
	Password      string             `json:"password,omitempty"`
	Namespace     string             `json:"namespace"`
	AssignedIP    string             `json:"assigned_ip"`
	AdminPubKey   []byte             `json:"admin_pub_key"`
	STUNServers   []string           `json:"stun_servers,omitempty"`
	InitialPeers  []mesh.TrustRecord `json:"initial_peers"`
	IssuedAt      int64              `json:"issued_at"`
	ExpiresAt     int64              `json:"expires_at"`
}

const (
	handoverVersion byte = 1
	ephemKeySize         = 32
	nonceSize            = chacha20poly1305.NonceSizeX // 24
	tsSize               = 8
	headerSize           = 1 + ephemKeySize + nonceSize + tsSize
)

// Validate checks that a QRPayload has valid keys and has not expired.
func (q *QRPayload) Validate(now time.Time) error {
	if q == nil || q.BootstrapWSSURL == "" || q.UUIDTopic == "" {
		return fmt.Errorf("%w: incomplete QR payload", domain.ErrInvalidInput)
	}
	if len(q.BrowserX25519Pub) != 32 || len(q.BrowserWGPub) != 32 {
		return fmt.Errorf("%w: invalid browser key length in QR", domain.ErrInvalidInput)
	}
	if q.ExpiresAt > 0 && now.Unix() > q.ExpiresAt {
		return fmt.Errorf("%w: QR bootstrap expired", domain.ErrAccessDenied)
	}
	return nil
}

// SealHandover encrypts a HandoverPacket for the browser's ephemeral X25519 public key.
func SealHandover(browserX25519PubBytes []byte, topic string, pkt HandoverPacket, now time.Time) ([]byte, error) {
	pub, err := ecdh.X25519().NewPublicKey(browserX25519PubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid browser X25519 public key: %v", domain.ErrInvalidInput, err)
	}

	ephemPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral key: %w", err)
	}
	shared, err := ephemPriv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("ecdh: %w", err)
	}
	symKey, err := deriveHandoverKey(shared, ephemPriv.PublicKey().Bytes(), pub.Bytes())
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.NewX(symKey)
	if err != nil {
		return nil, err
	}
	var nonce [nonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}

	header := make([]byte, headerSize)
	header[0] = handoverVersion
	copy(header[1:1+ephemKeySize], ephemPriv.PublicKey().Bytes())
	copy(header[1+ephemKeySize:1+ephemKeySize+nonceSize], nonce[:])
	binary.BigEndian.PutUint64(header[1+ephemKeySize+nonceSize:], uint64(now.Unix()))

	raw, err := json.Marshal(pkt)
	if err != nil {
		return nil, err
	}
	aad := append([]byte(topic+"\x00"), header...)
	ct := aead.Seal(nil, nonce[:], raw, aad)

	out := make([]byte, len(header)+len(ct))
	copy(out, header)
	copy(out[len(header):], ct)
	return out, nil
}

// OpenHandover decrypts and validates a HandoverPacket using the browser's ephemeral X25519 private key.
func OpenHandover(browserX25519Priv *ecdh.PrivateKey, topic string, envelope []byte, now time.Time) (*HandoverPacket, error) {
	if browserX25519Priv == nil {
		return nil, fmt.Errorf("%w: nil private key", domain.ErrInvalidInput)
	}
	if len(envelope) < headerSize+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("%w: handover envelope too short", domain.ErrInvalidSignature)
	}
	if envelope[0] != handoverVersion {
		return nil, fmt.Errorf("%w: unsupported handover version", domain.ErrInvalidInput)
	}

	header := envelope[:headerSize]
	ephemPubBytes := header[1 : 1+ephemKeySize]
	var nonce [nonceSize]byte
	copy(nonce[:], header[1+ephemKeySize:1+ephemKeySize+nonceSize])

	ephemPub, err := ecdh.X25519().NewPublicKey(ephemPubBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral key", domain.ErrInvalidSignature)
	}
	shared, err := browserX25519Priv.ECDH(ephemPub)
	if err != nil {
		return nil, fmt.Errorf("%w: ecdh failed", domain.ErrInvalidSignature)
	}
	symKey, err := deriveHandoverKey(shared, ephemPubBytes, browserX25519Priv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(symKey)
	if err != nil {
		return nil, err
	}

	aad := append([]byte(topic+"\x00"), header...)
	pt, err := aead.Open(nil, nonce[:], envelope[headerSize:], aad)
	if err != nil {
		return nil, fmt.Errorf("%w: handover authentication failed", domain.ErrInvalidSignature)
	}
	var pkt HandoverPacket
	if err := json.Unmarshal(pt, &pkt); err != nil {
		return nil, fmt.Errorf("%w: invalid handover json", domain.ErrInvalidInput)
	}
	if pkt.ExpiresAt > 0 && now.Unix() > pkt.ExpiresAt {
		return nil, fmt.Errorf("%w: handover credentials expired", domain.ErrAccessDenied)
	}
	return &pkt, nil
}

func deriveHandoverKey(shared, ephemPub, recipientPub []byte) ([]byte, error) {
	salt := append(append([]byte(nil), ephemPub...), recipientPub...)
	r := hkdf.New(sha256.New, shared, salt, []byte("network-qr-handover-v1"))
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

