package sshx

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Login keys: private keys the admin gives for the first login to a server
// (e.g. a key the hoster installed), possibly protected by a passphrase.
// The errors below never contain the key or the passphrase.
var (
	// ErrPassphraseNeeded: the key is encrypted and no passphrase was given.
	ErrPassphraseNeeded = errors.New("the key is protected by a passphrase")
	// ErrWrongPassphrase: the passphrase does not decrypt the key.
	ErrWrongPassphrase = errors.New("wrong passphrase for the key")
	// ErrKeyUnsupported: a key format or encryption the SSH library cannot
	// read; the error wrapping it says which and how to convert the key.
	ErrKeyUnsupported = errors.New("unsupported private key")
	// ErrKeyInvalid: not an SSH private key, or a damaged one.
	ErrKeyInvalid = errors.New("not a valid SSH private key")
)

// openSSHMagic starts the body of an "OPENSSH PRIVATE KEY" block
// (PROTOCOL.key in OpenSSH).
const openSSHMagic = "openssh-key-v1\x00"

// openSSHHeader is the unencrypted part of an OpenSSH private key.
type openSSHHeader struct {
	CipherName   string
	KdfName      string
	KdfOpts      string
	NumKeys      uint32
	PubKey       []byte
	PrivKeyBlock []byte
	Rest         []byte `ssh:"rest"`
}

// The encryptions golang.org/x/crypto/ssh can open.
var (
	openSSHCiphers = map[string]bool{"aes256-ctr": true, "aes256-cbc": true}
	// x509.DecryptPEMBlock (legacy OpenSSL "Proc-Type: 4,ENCRYPTED").
	pemCiphers = map[string]bool{"DES-CBC": true, "DES-EDE3-CBC": true, "AES-128-CBC": true, "AES-192-CBC": true, "AES-256-CBC": true}
	// Block types the library decrypts in the legacy format.
	pemEncryptedTypes = map[string]bool{"RSA PRIVATE KEY": true, "EC PRIVATE KEY": true}
	// Block types the library parses unencrypted.
	plainTypes = map[string]bool{"RSA PRIVATE KEY": true, "PRIVATE KEY": true, "EC PRIVATE KEY": true, "OPENSSH PRIVATE KEY": true}
)

// maxBcryptRounds is the library's cap on the KDF rounds of an OpenSSH key.
const maxBcryptRounds = 1 << 11

const convertHint = `re-save it in the OpenSSH format with "ssh-keygen -p -f FILE"`

// KeyEncrypted tells whether a private key needs a passphrase. A key whose
// format or encryption cannot be read fails with ErrKeyUnsupported (before
// anyone is asked for a passphrase), text that holds no key with
// ErrKeyInvalid.
func KeyEncrypted(pemBytes []byte) (bool, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return false, ErrKeyInvalid
	}
	switch {
	case block.Type == "ENCRYPTED PRIVATE KEY":
		return true, fmt.Errorf("%w: encrypted PKCS#8 keys cannot be read; %s", ErrKeyUnsupported, convertHint)
	case block.Type == "OPENSSH PRIVATE KEY":
		if !strings.HasPrefix(string(block.Bytes), openSSHMagic) {
			return false, ErrKeyInvalid
		}
		var h openSSHHeader
		if err := ssh.Unmarshal(block.Bytes[len(openSSHMagic):], &h); err != nil {
			return false, ErrKeyInvalid
		}
		if h.CipherName == "none" && h.KdfName == "none" {
			return false, nil
		}
		if h.KdfName != "bcrypt" {
			return true, fmt.Errorf("%w: key derivation %q (only bcrypt is supported); %s", ErrKeyUnsupported, h.KdfName, convertHint)
		}
		if !openSSHCiphers[h.CipherName] {
			return true, fmt.Errorf("%w: cipher %q (aes256-ctr and aes256-cbc are supported); "+
				`re-encrypt it with "ssh-keygen -p -Z aes256-ctr -f FILE"`, ErrKeyUnsupported, h.CipherName)
		}
		var opts struct {
			Salt   string
			Rounds uint32
		}
		if err := ssh.Unmarshal([]byte(h.KdfOpts), &opts); err != nil {
			return true, ErrKeyInvalid
		}
		if opts.Rounds > maxBcryptRounds {
			return true, fmt.Errorf("%w: %d bcrypt rounds (at most %d are supported); "+
				`re-encrypt it with "ssh-keygen -p -a 16 -f FILE"`, ErrKeyUnsupported, opts.Rounds, maxBcryptRounds)
		}
		return true, nil
	case strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED"):
		mode, _, _ := strings.Cut(block.Headers["DEK-Info"], ",")
		if !pemCiphers[mode] {
			return true, fmt.Errorf("%w: PEM encryption %q; %s", ErrKeyUnsupported, mode, convertHint)
		}
		if !pemEncryptedTypes[block.Type] {
			return true, fmt.Errorf("%w: encrypted %q keys cannot be read; %s", ErrKeyUnsupported, block.Type, convertHint)
		}
		return true, nil
	case !plainTypes[block.Type]:
		return false, fmt.Errorf("%w: %q keys cannot be read (RSA, ECDSA and Ed25519 keys in the OpenSSH, PKCS#1, PKCS#8 "+
			"and SEC 1 formats can)", ErrKeyUnsupported, block.Type)
	}
	return false, nil
}

// ParseLoginKey parses a private key in any format golang.org/x/crypto/ssh
// reads, decrypting it with passphrase if it is encrypted (a passphrase
// given for a plain key is ignored). Errors wrap the Err* values of this
// file. The caller clears passphrase after the call.
func ParseLoginKey(pemBytes, passphrase []byte) (ssh.Signer, error) {
	encrypted, err := KeyEncrypted(pemBytes)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemBytes)
	if !encrypted {
		k, err := ssh.ParsePrivateKey(pemBytes)
		var pm *ssh.PassphraseMissingError
		switch {
		case errors.As(err, &pm):
			return nil, ErrPassphraseNeeded
		case err != nil && block.Type != "OPENSSH PRIVATE KEY" && wellFormedDER(block.Bytes):
			return nil, unreadable(err)
		case err != nil:
			// The library's text is not passed on: it may be about broken
			// secret input.
			return nil, ErrKeyInvalid
		}
		return k, nil
	}
	if len(passphrase) == 0 {
		return nil, ErrPassphraseNeeded
	}
	k, err := ssh.ParsePrivateKeyWithPassphrase(pemBytes, passphrase)
	if err == nil {
		return k, nil
	}
	if errors.Is(err, x509.IncorrectPasswordError) {
		return nil, ErrWrongPassphrase
	}
	if block.Type == "OPENSSH PRIVATE KEY" {
		// OpenSSH checks the passphrase (the check bytes matched), so the
		// key itself is broken.
		return nil, ErrKeyInvalid
	}
	// The legacy PEM encryption does not catch every wrong passphrase: the
	// padding of the noise a wrong one gives may look right, and the noise
	// then fails to parse. Well-formed DER means the passphrase was right
	// and the key is of a kind the library cannot read.
	//lint:ignore SA1019 the legacy format is what is being read.
	der, derr := x509.DecryptPEMBlock(block, passphrase) //nolint:staticcheck
	defer clear(der)
	if derr == nil && wellFormedDER(der) {
		return nil, unreadable(err)
	}
	return nil, ErrWrongPassphrase
}

// wellFormedDER tells whether b is exactly one DER SEQUENCE, as a private
// key structure is.
func wellFormedDER(b []byte) bool {
	var v asn1.RawValue
	rest, err := asn1.Unmarshal(b, &v)
	return err == nil && len(rest) == 0 && v.Class == asn1.ClassUniversal && v.Tag == asn1.TagSequence
}

// unreadable is a well-formed key the library cannot read (e.g. an EC key
// with explicit curve parameters, as LibreSSL writes them). The library's
// text names the reason, not key material.
func unreadable(err error) error {
	return fmt.Errorf("%w: %v; %s", ErrKeyUnsupported, err, convertHint)
}
