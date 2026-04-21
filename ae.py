from Crypto.Cipher import AES
from Crypto.Hash import HMAC, SHA256
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

ENCRYPT_AND_MAC_IS_DOOMED = True  # vulnerable to tampering 
MAC_THEN_ENCRYPT_IS_DOOMED = True  # verification not absolute
ENCRYPT_THEN_MAC_IS_DOOMED = False  # secure approach

def hmac_sha256(data: bytes, key: bytes) -> bytes:
    h = HMAC.new(key, digestmod=SHA256)
    h.update(data)
    return h.digest()

def cbc_encrypt(p: bytes, iv: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, iv)
    c = cipher.encrypt(pad(p, AES.block_size))
    return iv + c

def cbc_decrypt(c: bytes, key: bytes) -> bytes:
    iv = c[:AES.block_size]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(c[AES.block_size:]), AES.block_size)

# ---------- Encrypt-and-MAC ----------
def encrypt_and_mac(p: bytes, iv: bytes, cipher_key: bytes, mac_key: bytes) -> (bytes, bytes):
    """ Encrypts plaintext, separately computes a MAC tag"""
    c = cbc_encrypt(p, iv, cipher_key) # Encrypt plaintext
    t = hmac_sha256(p, mac_key)  # MAC is computed on plaintext
    return c, t

def decrypt_and_verify(c: bytes, t: bytes, cipher_key: bytes, mac_key: bytes) -> bytes:
    p = cbc_decrypt(c, cipher_key) # Decrypt ciphertext
    expected_t = hmac_sha256(p, mac_key)  # Recompute MAC 
    if t != expected_t: 
        raise ValueError("Invalid tag")  # If MAC doesn't match, data has been tampered with
    return p

# ---------- MAC-then-Encrypt ----------
def mac_then_encrypt(p: bytes, iv: bytes, cipher_key: bytes, mac_key: bytes) -> bytes:
    """ Computes MAC on plaintext, then encrypts both plaintext and MAC. """
    t = hmac_sha256(p, mac_key)  
    return cbc_encrypt(p + t, iv, cipher_key)

def decrypt_then_verify(c: bytes, cipher_key: bytes, mac_key: bytes) -> bytes:
    pt_with_mac = cbc_decrypt(c, cipher_key) # Decrypt
    p, t = pt_with_mac[:-SHA256.digest_size], pt_with_mac[-SHA256.digest_size:]  # Separate message from MAC
    expected_t = hmac_sha256(p, mac_key) # Compute expected MAC
    if t != expected_t:
        raise ValueError("Invalid tag")
    return p

# ---------- Encrypt-then-MAC ----------
def encrypt_then_mac(p: bytes, iv: bytes, cipher_key: bytes, mac_key: bytes) -> (bytes, bytes):
    """ Encrypts plaintext, then computes MAC on ciphertext. """
    c = cbc_encrypt(p, iv, cipher_key)
    t = hmac_sha256(c, mac_key)  # MAC is computed on ciphertext ->  intergrity
    return c, t

def verify_then_decrypt(c: bytes, t: bytes, cipher_key: bytes, mac_key: bytes) -> bytes:
    expected_t = hmac_sha256(c, mac_key)  # Compute expected MAC on ciphertext
    if t != expected_t:
        raise ValueError("Invalid tag")
    return cbc_decrypt(c, cipher_key)  # Only decrypt if integrity is verified




if __name__ == "__main__":
    iv = get_random_bytes(AES.block_size)
    cipher_key = get_random_bytes(AES.block_size)
    mac_key = get_random_bytes(AES.block_size)
    message = b"Hello world"
    #print(message)


    c, t = encrypt_and_mac(message, iv, cipher_key, mac_key)
    #print( c)
    #print( t)
    p = decrypt_and_verify(c, t, cipher_key, mac_key)
    #print("DAV output:", p)

    #p = decrypt_and_verify(c, b"invalid", cipher_key, mac_key)
    #print(c)

    c = mac_then_encrypt(message, iv, cipher_key, mac_key)
    p = decrypt_then_verify(c, cipher_key, mac_key)

    #print("DTV: Output:", p)

    #  c = c[:18] + b"x" + c[19:]
    #  p = decrypt_then_verify(c, cipher_key, mac_key)
    #print("E-T-M :", c)

    c, t = encrypt_then_mac(message, iv, cipher_key, mac_key)
    p = verify_then_decrypt(c, t, cipher_key, mac_key)
    #  p = verify_then_decrypt(c, b"invalid", cipher_key, mac_key)
    # print("Decrypt:", p)
