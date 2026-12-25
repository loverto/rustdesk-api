package service

import (
    "crypto/rand"
    "encoding/base64"
    "io"
    "strings"
)

const p2pOpaquePrefix = "rd1_"

// A normal opaque access token remains an opaque string to the existing
// stock clients. The prefix denotes the stronger issuance format, but is
// never itself proof of identity: the exact active database binding is
// mandatory during resolution.
func issueOpaqueAccessToken(source io.Reader) (string,error) {
    var entropy [32]byte
    if _, err := io.ReadFull(source, entropy[:]); err != nil {
        return "", err
    }
    return p2pOpaquePrefix + base64.RawURLEncoding.EncodeToString(entropy[:]),nil
}

func newOpaqueAccessToken() (string,error) {
    return issueOpaqueAccessToken(rand.Reader)
}

func hasStrongOpaqueFormat(token string) bool {
    if !strings.HasPrefix(token,p2pOpaquePrefix) {
        return false
    }
    suffix := strings.TrimPrefix(token,p2pOpaquePrefix)
    raw,err := base64.RawURLEncoding.DecodeString(suffix)
    return err==nil && len(raw)==32 && base64.RawURLEncoding.EncodeToString(raw)==suffix
}
