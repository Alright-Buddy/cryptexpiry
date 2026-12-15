from cryptography.hazmat.primitives.asymmetric import dh, ec, rsa  # @expect PQ001


def make_keys():
    """Create the RSA and EC keys used by the service."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # @expect PQ001 PQ301
    other = RSA.generate(3072)  # @expect PQ001
    pk = ec.generate_private_key(ec.SECP384R1())  # @expect PQ002
    params = dh.generate_parameters(generator=2, key_size=2048)  # @expect PQ005
    pub, priv = rsa_lib.newkeys(512)  # @expect PQ001 PQ301
    cipher = AES.new(key, AES.MODE_ECB)  # @expect PQ303
    rates = ecb_rates()  # @expect
    return key
