package main

func keys() {
	priv, _ := rsa.GenerateKey(rand.Reader, 1024) // @expect PQ001 PQ301
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // @expect PQ002
	curve := ecdh.P384() // @expect PQ002
	a := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}} // @expect PQ002
	b := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} // @expect PQ910
	h := sha256.New() // @expect PQ012
	u := "https://example.com/rsa" // @expect PQ001
	timeout := time.Second * 1024 // @expect
}
