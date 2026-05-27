import os
import json
from datetime import datetime
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

class SigningEngine:
    @staticmethod
    def get_file_hash(filepath):
        """Вычисляет SHA-256 хэш файла по кускам."""
        digest = hashes.Hash(hashes.SHA256())
        with open(filepath, "rb") as f:
            while chunk := f.read(8192):
                digest.update(chunk)
        return digest.finalize().hex()

    @classmethod
    def create_signature(cls, file_paths, private_key_path, output_manifest_path, owner_name="Unknown"):
        """
        Создает манифест со штампом времени, информацией о владельце и хэшами файлов,
        после чего подписывает его приватным ключом RSA.
        """
        if not file_paths:
            return False, "No selected files"
        if not os.path.exists(private_key_path):
            return False, "The private key not found."

        try:
            # 1. Загрузка приватного ключа
            with open(private_key_path, "rb") as f:
                private_key = serialization.load_pem_private_key(f.read(), password=None)

            # 2. Получаем текущее системное время
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            # 3. Формируем структуру JSON-манифеста
            manifest_data = {
                "owner": owner_name,
                "timestamp": timestamp,
                "files": {}
            }
            
            for path in file_paths:
                if os.path.isfile(path):
                    manifest_data["files"][os.path.basename(path)] = cls.get_file_hash(path)

            # Сериализуем в байты с сортировкой ключей для стабильности хэша
            manifest_bytes = json.dumps(manifest_data, sort_keys=True, indent=2).encode('utf-8')

            # 4. Вычисляем криптографическую подпись манифеста
            signature = private_key.sign(
                manifest_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )

            # 5. Записываем в упакованный бинарный файл .sig (длина подписи + подпись + манифест)
            with open(output_manifest_path, "wb") as f:
                f.write(len(signature).to_bytes(4, byteorder='big'))
                f.write(signature)
                f.write(manifest_bytes)

            return True, f"Sign successfully created: {os.path.basename(output_manifest_path)}"
        except Exception as e:
            return False, f"Error: {e}"

    @classmethod
    def verify_signature(cls, manifest_sig_path, public_key_path, target_dir):
        """
        Проверяет подпись манифеста, извлекает метаданные 
        и сверяет целостность всех файлов в папке.
        """
        if not os.path.exists(manifest_sig_path) or not os.path.exists(public_key_path):
            return False, ["Sig file or Public Key not found."]

        try:
            # 1. Загрузка публичного ключа
            with open(public_key_path, "rb") as f:
                public_key = serialization.load_pem_public_key(f.read())

            # 2. Чтение структуры из .sig файла
            with open(manifest_sig_path, "rb") as f:
                sig_len = int.from_bytes(f.read(4), byteorder='big')
                signature = f.read(sig_len)
                manifest_bytes = f.read()

            # 3. Верификация подписи через RSA
            public_key.verify(
                signature,
                manifest_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
            
            # Чтение проверенных данных
            manifest_data = json.loads(manifest_bytes.decode('utf-8'))
            owner = manifest_data.get("owner", "Unknown")
            timestamp = manifest_data.get("timestamp", "Unknown")
            
            logs = [
                "Sign approved.",
                f"Author(Owner): {owner}",
                f"Date: {timestamp}",
                "----------------------------------------"
            ]
            
            # 4. Пофайловая проверка содержимого папки
            all_files_ok = True
            for filename, expected_hash in manifest_data.get("files", {}).items():
                full_file_path = os.path.join(target_dir, filename)
                
                if not os.path.exists(full_file_path):
                    logs.append(f"No file in the path: {filename}")
                    all_files_ok = False
                    continue

                current_hash = cls.get_file_hash(full_file_path)
                if current_hash == expected_hash:
                    logs.append(f"OK: {filename}")
                else:
                    logs.append(f"Changed: {filename} (!)")
                    all_files_ok = False

            return all_files_ok, logs

        except Exception as e:
            return False, [f"Failed: {e}"]
