package challenge

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"html/template"
	"math/bits"
	"strconv"
	"strings"
)

// The probe is a small program derived from each token's nonce with the
// server key, inlined into the challenge page. The page must return its
// result, so a canned signal blob replayed from a script no longer passes:
// the client has to execute our JavaScript, including two DOM-dependent
// steps (a plain JS engine without a DOM gets them wrong).
//
// Ops work on uint32 and are written so that JavaScript (>>>0, Math.imul)
// and Go compute exactly the same value.

type probeOp struct {
	kind byte // 0 add, 1 xor, 2 mul, 3 rotl, 4 dom-add, 5 dom-xor
	c    uint32
}

// DOM facts every browser agrees on.
const (
	domDivTagLen  = 3 // document.createElement("div").tagName == "DIV"
	domRootNodeLn = 4 // document.documentElement.nodeName == "HTML"
)

func (is *Issuer) probeProgram(nonce string) (uint32, []probeOp) {
	m := hmac.New(sha256.New, is.key)
	m.Write([]byte("probe\x00"))
	m.Write([]byte(nonce))
	seed := m.Sum(nil)
	for len(seed) < 96 {
		h := sha256.Sum256(seed)
		seed = append(seed, h[:]...)
	}
	x0 := binary.BigEndian.Uint32(seed[0:4])
	n := 8 + int(seed[4]%5) // 8..12 ops
	ops := make([]probeOp, n)
	for i := range ops {
		b := seed[5+i*5:]
		ops[i] = probeOp{kind: b[0] % 6, c: binary.BigEndian.Uint32(b[1:5])}
	}
	ops[2].kind, ops[n-2].kind = 4, 5 // always two DOM steps
	for i := range ops {
		switch ops[i].kind {
		case 2:
			ops[i].c |= 1
		case 3:
			ops[i].c = ops[i].c%31 + 1
		}
	}
	return x0, ops
}

func (is *Issuer) probeAnswer(nonce string) uint32 {
	x, ops := is.probeProgram(nonce)
	for _, op := range ops {
		switch op.kind {
		case 0:
			x += op.c
		case 1:
			x ^= op.c
		case 2:
			x *= op.c
		case 3:
			x = bits.RotateLeft32(x, int(op.c))
		case 4:
			x += op.c * domDivTagLen
		case 5:
			x ^= op.c + domRootNodeLn
		}
	}
	return x
}

func (is *Issuer) probeJS(nonce string) string {
	x, ops := is.probeProgram(nonce)
	var b strings.Builder
	fmt.Fprintf(&b, "var __abp=function(){var v=0x%x;", x)
	for _, op := range ops {
		switch op.kind {
		case 0:
			fmt.Fprintf(&b, "v=(v+0x%x)>>>0;", op.c)
		case 1:
			fmt.Fprintf(&b, "v=(v^0x%x)>>>0;", op.c)
		case 2:
			fmt.Fprintf(&b, "v=Math.imul(v,0x%x)>>>0;", op.c)
		case 3:
			fmt.Fprintf(&b, "v=((v<<%d)|(v>>>%d))>>>0;", op.c, 32-op.c)
		case 4:
			fmt.Fprintf(&b, "v=(v+Math.imul(0x%x,document.createElement(\"div\").tagName.length))>>>0;", op.c)
		case 5:
			fmt.Fprintf(&b, "v=(v^(0x%x+document.documentElement.nodeName.length))>>>0;", op.c)
		}
	}
	b.WriteString("return v;};")
	return b.String()
}

// tokenNonce extracts the nonce of a token this issuer signed.
func (is *Issuer) tokenNonce(tok string) (string, bool) {
	payload, ok := is.open("tok", tok)
	if !ok {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return "", false
	}
	var t token
	if json.Unmarshal(raw, &t) != nil || t.Nonce == "" {
		return "", false
	}
	return t.Nonce, true
}

// ProbeJS is the script to inline into the challenge page for tok.
func (is *Issuer) ProbeJS(tok string) template.JS {
	n, ok := is.tokenNonce(tok)
	if !ok {
		return ""
	}
	return template.JS(is.probeJS(n))
}

// ProbeAnswer is the value a browser running the probe for tok returns.
func (is *Issuer) ProbeAnswer(tok string) string {
	n, ok := is.tokenNonce(tok)
	if !ok {
		return ""
	}
	return strconv.FormatUint(uint64(is.probeAnswer(n)), 10)
}
