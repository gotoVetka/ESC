import os
import struct
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

class CryptoEngine:
    @staticmethod
    def aes_encrypt(path, pwd, replace):
        # 1. Генерация ключа из пароля
        salt, nonce = os.urandom(16), os.urandom(12)
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
        key = kdf.derive(pwd.encode())
        aesgcm = AESGCM(key)

        # 2. Шифрование оригинального имени файла
        orig_name = os.path.basename(path).encode('utf-8')
        enc_name = aesgcm.encrypt(nonce, orig_name, b"name_auth")
        
        # 3. Шифрование содержимого
        with open(path, 'rb') as f: 
            data = f.read()
        enc_data = aesgcm.encrypt(nonce, data, b"data_auth")

        # 4. Запись метаданных и данных в новый файл (имя заменяется на случайное/анонимное)
        dir_name = os.path.dirname(path)
        out_path = os.path.join(dir_name, os.urandom(8).hex() + ".aes")
        
        with open(out_path, 'wb') as f:
            f.write(salt + nonce)
            f.write(struct.pack(">I", len(enc_name))) # 4 байта под длину имени
            f.write(enc_name)
            f.write(enc_data)

        if replace: 
            os.remove(path)
        return out_path

    @staticmethod
    def aes_decrypt(path, pwd, replace):
        with open(path, 'rb') as f: 
            raw = f.read()

        # Разбор структуры файла
        salt, nonce = raw[:16], raw[16:28]
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
        key = kdf.derive(pwd.encode())
        aesgcm = AESGCM(key)

        # Чтение зашифрованного имени
        name_len = struct.unpack(">I", raw[28:32])[0]
        enc_name = raw[32:32 + name_len]
        enc_data = raw[32 + name_len:]

        # Расшифровка имени и контента
        orig_name = aesgcm.decrypt(nonce, enc_name, b"name_auth").decode('utf-8')
        pt = aesgcm.decrypt(nonce, enc_data, b"data_auth")

        # Восстановление оригинального файла
        dir_name = os.path.dirname(path)
        out = os.path.join(dir_name, orig_name)
        
        with open(out, 'wb') as f: 
            f.write(pt)

        if replace: 
            os.remove(path)
        return out

    @staticmethod
    def rsa_encrypt(path, key_path, replace):
        # Игнорирование ключей при шифровании
        file_name = os.path.basename(path).lower()
        if file_name in ["private_key.pem", "public_key.pem"]:
            return None  # Возвращаем None, чтобы UI знал, что файл пропущен

        # Чтение публичного ключа RSA
        with open(key_path, "rb") as f: 
            pub_key = serialization.load_pem_public_key(f.read())

        # Для файлов используется гибридное шифрование (Генерируем случайный AES ключ)
        session_key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        aesgcm = AESGCM(session_key)

        # Шифруем имя файла и контент сессионным AES ключом
        orig_name = os.path.basename(path).encode('utf-8')
        enc_name = aesgcm.encrypt(nonce, orig_name, b"rsa_name")
        
        with open(path, "rb") as f: 
            data = f.read()
        enc_data = aesgcm.encrypt(nonce, data, b"rsa_data")

        # Шифруем сам сессионный AES-ключ с помощью RSA
        encrypted_session_key = pub_key.encrypt(
            session_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )

        # Сохраняем в анонимный .rsa файл
        dir_name = os.path.dirname(path)
        out_path = os.path.join(dir_name, os.urandom(8).hex() + ".rsa")

        with open(out_path, "wb") as f:
            f.write(struct.pack(">I", len(encrypted_session_key))) # Длина RSA блока
            f.write(encrypted_session_key)
            f.write(nonce) # 12 байт
            f.write(struct.pack(">I", len(enc_name))) # Длина имени
            f.write(enc_name)
            f.write(enc_data)

        if replace: 
            os.remove(path)
        return out_path


    @staticmethod
    def rsa_decrypt(path, key_path, replace):
        # Чтение приватного ключа RSA
        with open(key_path, "rb") as f:
            priv_key = serialization.load_pem_private_key(f.read(), password=None)

        with open(path, "rb") as f:
            raw = f.read()

        # Разбор структуры RSA файла
        rsa_len = struct.unpack(">I", raw[:4])[0]
        encrypted_session_key = raw[4:4 + rsa_len]
        
        offset = 4 + rsa_len
        nonce = raw[offset:offset + 12]
        
        offset += 12
        name_len = struct.unpack(">I", raw[offset:offset + 4])[0]
        
        offset += 4
        enc_name = raw[offset:offset + name_len]
        enc_data = raw[offset + name_len:]

        # Расшифровка сессионного AES-ключа через RSA
        session_key = priv_key.decrypt(
            encrypted_session_key,
            padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        aesgcm = AESGCM(session_key)

        # Расшифровка оригинального имени и контента
        orig_name = aesgcm.decrypt(nonce, enc_name, b"rsa_name").decode('utf-8')
        pt = aesgcm.decrypt(nonce, enc_data, b"rsa_data")

        # Восстановление файла
        dir_name = os.path.dirname(path)
        out = os.path.join(dir_name, orig_name)

        with open(out, 'wb') as f:
            f.write(pt)

        if replace:
            os.remove(path)
        return out

    @staticmethod
    def generate_rsa_keys(output_dir):
        """Генерирует пару ключей RSA и сохраняет их в указанную папку."""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        public_key = private_key.public_key()

        # Сохранение приватного ключа
        priv_path = os.path.join(output_dir, "private_key.pem")
        with open(priv_path, "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            ))

        # Сохранение публичного ключа
        pub_path = os.path.join(output_dir, "public_key.pem")
        with open(pub_path, "wb") as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))

        return priv_path, pub_path