extends Node

## Signs save files so players can't edit them. Uses RSA.
var crypto = Crypto.new() # @expect PQ302
var key: CryptoKey # @expect PQ302


func _ready() -> void:
	key = crypto.generate_rsa(1024) # @expect PQ001 PQ301
	var cert = crypto.generate_self_signed_certificate(key, "CN=game") # @expect PQ302
	var ctx = HashingContext.new()
	ctx.start(HashingContext.HASH_SHA1) # @expect PQ007
	var aes = AESContext.new()
	aes.start(AESContext.MODE_ECB_ENCRYPT, key_bytes) # @expect PQ303
	aes.start(AESContext.MODE_CBC_ENCRYPT, key_bytes, iv) # @expect
