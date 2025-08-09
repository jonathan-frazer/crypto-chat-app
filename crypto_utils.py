import os
import json
import base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import HMAC, SHA256
import secrets


class CryptoUtils:
    def __init__(self):
        self.backend = default_backend()
    
    def generate_rsa_key_pair(self, key_size=2048):
        """Generate RSA key pair"""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=self.backend
        )
        public_key = private_key.public_key()
        return private_key, public_key
    
    def serialize_public_key(self, public_key):
        """Serialize public key to PEM format"""
        pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem
    
    def deserialize_public_key(self, pem_data):
        """Deserialize public key from PEM format"""
        public_key = serialization.load_pem_public_key(
            pem_data,
            backend=self.backend
        )
        return public_key
    
    def encrypt_with_rsa(self, data, public_key):
        """Encrypt data with RSA public key"""
        encrypted = public_key.encrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return encrypted
    
    def decrypt_with_rsa(self, encrypted_data, private_key):
        """Decrypt data with RSA private key"""
        decrypted = private_key.decrypt(
            encrypted_data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return decrypted
    
    def generate_aes_key(self, key_size=256):
        """Generate random AES key"""
        return os.urandom(key_size // 8)
    
    def encrypt_with_aes(self, data, key, mode='CBC'):
        """Encrypt data with AES"""
        if mode == 'CBC':
            iv = os.urandom(16)
            cipher = AES.new(key, AES.MODE_CBC, iv)
            padded_data = pad(data, AES.block_size)
            encrypted_data = cipher.encrypt(padded_data)
            
            # Create HMAC for integrity
            h = HMAC.new(key, digestmod=SHA256)
            h.update(iv + encrypted_data)
            hmac = h.digest()
            
            return {
                'iv': base64.b64encode(iv).decode('utf-8'),
                'data': base64.b64encode(encrypted_data).decode('utf-8'),
                'hmac': base64.b64encode(hmac).decode('utf-8')
            }
        else:
            raise ValueError("Only CBC mode is supported")
    
    def decrypt_with_aes(self, encrypted_package, key, mode='CBC'):
        """Decrypt data with AES"""
        if mode == 'CBC':
            iv = base64.b64decode(encrypted_package['iv'])
            encrypted_data = base64.b64decode(encrypted_package['data'])
            hmac = base64.b64decode(encrypted_package['hmac'])
            
            # Verify HMAC
            h = HMAC.new(key, digestmod=SHA256)
            h.update(iv + encrypted_data)
            try:
                h.verify(hmac)
            except ValueError:
                raise ValueError("HMAC verification failed - message integrity compromised")
            
            cipher = AES.new(key, AES.MODE_CBC, iv)
            decrypted_padded = cipher.decrypt(encrypted_data)
            decrypted_data = unpad(decrypted_padded, AES.block_size)
            
            return decrypted_data
        else:
            raise ValueError("Only CBC mode is supported")
    
    def hash_password(self, password, salt=None):
        """Hash password with salt"""
        if salt is None:
            salt = os.urandom(16)
        
        key = PBKDF2(password.encode('utf-8'), salt, dkLen=32)
        return {
            'hash': base64.b64encode(key).decode('utf-8'),
            'salt': base64.b64encode(salt).decode('utf-8')
        }
    
    def verify_password(self, password, stored_hash, salt):
        """Verify password against stored hash"""
        stored_hash_bytes = base64.b64decode(stored_hash)
        salt_bytes = base64.b64decode(salt)
        
        key = PBKDF2(password.encode('utf-8'), salt_bytes, dkLen=32)
        return key == stored_hash_bytes
