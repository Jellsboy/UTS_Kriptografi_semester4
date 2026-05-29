from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import time
from cryptography.hazmat.primitives import serialization

# ==========================================
# INPUT PLAINTEXT DARI USER
# ==========================================
teks = input("Masukkan plaintext: ")
plaintext = teks.encode()

print("\n" + "=" * 60)
print("PERBANDINGAN KRIPTOGRAFI SIMETRIS DAN ASIMETRIS")
print("=" * 60)

# ==========================================
# FERNET (SIMETRIS)
# ==========================================
print("\n[1] FERNET (SIMETRIS)")

key = Fernet.generate_key()
fernet = Fernet(key)

start_enc = time.perf_counter()
ciphertext_fernet = fernet.encrypt(plaintext)
end_enc = time.perf_counter()

start_dec = time.perf_counter()
decrypted_fernet = fernet.decrypt(ciphertext_fernet)
end_dec = time.perf_counter()

fernet_encrypt_time = (end_enc - start_enc) * 1000
fernet_decrypt_time = (end_dec - start_dec) * 1000

print("Plaintext :", teks)
print("Ciphertext:", ciphertext_fernet.decode())
print("Hasil Dekripsi:", decrypted_fernet.decode())

# ==========================================
# RSA (ASIMETRIS)
# ==========================================
print("\n[2] RSA (ASIMETRIS)")

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

public_key = private_key.public_key()

pem_public = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

pem_private = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)

print("\nPUBLIC KEY:")
print(pem_public.decode())

print("\nPRIVATE KEY:")
print(pem_private.decode())

start_enc = time.perf_counter()
ciphertext_rsa = public_key.encrypt(
    plaintext,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
end_enc = time.perf_counter()

start_dec = time.perf_counter()
decrypted_rsa = private_key.decrypt(
    ciphertext_rsa,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
end_dec = time.perf_counter()

rsa_encrypt_time = (end_enc - start_enc) * 1000
rsa_decrypt_time = (end_dec - start_dec) * 1000

print("Plaintext :", teks)
print("Ciphertext (hex):")

cipher_hex = ciphertext_rsa.hex()
for i in range(0, len(cipher_hex), 64):
    print(cipher_hex[i:i+64])

print("Hasil Dekripsi:", decrypted_rsa.decode())

# ==========================================
# TABEL HASIL
# ==========================================
print("\n" + "=" * 90)
print("HASIL PENGUJIAN")
print("=" * 90)

print(
    f"{'Metode':<10}"
    f"{'Waktu Enkripsi':<20}"
    f"{'Waktu Dekripsi':<20}"
    f"{'Ukuran Ciphertext':<20}"
    f"{'Tingkat Keamanan'}"
)

print("-" * 90)

print(
    f"{'Fernet':<10}"
    f"{str(round(fernet_encrypt_time,4)) + ' ms':<20}"
    f"{str(round(fernet_decrypt_time,4)) + ' ms':<20}"
    f"{str(len(ciphertext_fernet)) + ' byte':<20}"
    f"{'AES-128 (Tinggi)'}"
)

print(
    f"{'RSA':<10}"
    f"{str(round(rsa_encrypt_time,4)) + ' ms':<20}"
    f"{str(round(rsa_decrypt_time,4)) + ' ms':<20}"
    f"{str(len(ciphertext_rsa)) + ' byte':<20}"
    f"{'RSA-2048 (Sangat Tinggi)'}"
)