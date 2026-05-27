import os
import io
import zipfile
import struct
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

class ContainerEngine:
    # Глобальный словарь для отслеживания «смонтированных» в интерфейсе путей
    # Ключ: mount_point, Значение: {container_path, password, files_dict}
    MOUNTED_DRIVES = {}

    @classmethod
    def create_container(cls, filepath, password, size_mb):
        """Создает пустую зашифрованную структуру контейнера."""
        try:
            # Генерируем ключ авторизации и пустой архив памяти
            salt, nonce = os.urandom(16), os.urandom(12)
            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
            key = kdf.derive(password.encode())
            
            # Создаем структуру пустого ZIP-архива в памяти
            memory_zip = io.BytesIO()
            with zipfile.ZipFile(memory_zip, 'w') as zf:
                # Записываем маркерный пустой файл инициализации
                zf.writestr('.v_init', b'encrypted_volume_root')
                
            empty_zip_data = memory_zip.getvalue()
            aesgcm = AESGCM(key)
            enc_data = aesgcm.encrypt(nonce, empty_zip_data, b"volume_auth")

            # Запись контейнера на диск
            with open(filepath, 'wb') as f:
                f.write(salt + nonce)
                f.write(struct.pack(">Q", size_mb * 1024 * 1024)) # Фиксированный лимит размера
                f.write(enc_data)
                
            return True, f"Container created({size_mb} MB)."
        except Exception as e:
            return False, f"Creation Error: {e}"

    @classmethod
    def mount_container(cls, filepath, password, mount_point):
        """«Монтирует» контейнер: расшифровывает структуру и создает реальную папку на диске для работы."""
        if mount_point in cls.MOUNTED_DRIVES:
            return False, "This mount point is already taken"
            
        if not os.path.exists(filepath):
            return False, "Container file not found."

        try:
            with open(filepath, 'rb') as f:
                raw = f.read()

            salt, nonce = raw[:16], raw[16:28]
            max_size = struct.unpack(">Q", raw[28:36])[0]
            enc_data = raw[36:]

            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
            key = kdf.derive(password.encode())
            
            # Расшифровка контента контейнера
            aesgcm = AESGCM(key)
            decrypted_zip = aesgcm.decrypt(nonce, enc_data, b"volume_auth")

            # Создаем директорию монтирования на компьютере
            os.makedirs(mount_point, exist_ok=True)

            # Распаковываем файлы во временную рабочую директорию монтирования
            with zipfile.ZipFile(io.BytesIO(decrypted_zip), 'r') as zf:
                zf.extractall(mount_point)

            # Регистрируем смонтированный диск в памяти процесса
            cls.MOUNTED_DRIVES[mount_point] = {
                "container_path": filepath,
                "password": password,
                "max_size": max_size
            }
            return True, f"The container was successfully mounted into the folder {mount_point}."
        except Exception as e:
            return False, f"Invalid password or damaged container: {e}"

    @classmethod
    def umount_container(cls, mount_point):
        """«Размонтирует»: собирает изменения из папки, шифрует обратно в контейнер и очищает папку."""
        if mount_point not in cls.MOUNTED_DRIVES:
            return False, "The mount point is not active or not found."

        try:
            meta = cls.MOUNTED_DRIVES[mount_point]
            filepath = meta["container_path"]
            password = meta["password"]

            # 1. Сканируем папку монтирования и упаковываем текущие файлы в ZIP-буфер
            memory_zip = io.BytesIO()
            total_size = 0
            with zipfile.ZipFile(memory_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
                for root, _, files in os.walk(mount_point):
                    for file in files:
                        full_path = os.path.join(root, file)
                        rel_path = os.path.relpath(full_path, mount_point)
                        total_size += os.path.getsize(full_path)
                        
                        if total_size > meta["max_size"]:
                            return False, "Error: Encrypted container size limit exceeded"
                            
                        zf.write(full_path, rel_path)

            # 2. Перезаписываем и шифруем контейнер новыми данными
            salt, nonce = os.urandom(16), os.urandom(12)
            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100000)
            key = kdf.derive(password.encode())
            
            aesgcm = AESGCM(key)
            enc_data = aesgcm.encrypt(nonce, memory_zip.getvalue(), b"volume_auth")

            with open(filepath, 'wb') as f:
                f.write(salt + nonce)
                f.write(struct.pack(">Q", meta["max_size"]))
                f.write(enc_data)

            # 3. Полностью удаляем временные незашифрованные файлы из точки монтирования
            for root, dirs, files in os.walk(mount_point, topdown=False):
                for file in files:
                    os.remove(os.path.join(root, file))
                for directory in dirs:
                    os.rmdir(os.path.join(root, directory))
            os.rmdir(mount_point)

            # Удаляем запись из реестра монтирования
            del cls.MOUNTED_DRIVES[mount_point]
            return True, "The container is closed, changes are saved, the folder is cleared."
        except Exception as e:
            return False, f"Error while unmounting: {e}"
    @classmethod
    def umount_all(cls):
        """Размонтирует абсолютно все активные контейнеры при закрытии программы."""
        # Копируем ключи (точки монтирования), так как оригинальный словарь будет изменяться внутри umount_container
        active_mounts = list(cls.MOUNTED_DRIVES.keys())
        results = []
        
        for mount_point in active_mounts:
            success, msg = cls.umount_container(mount_point)
            results.append((mount_point, success, msg))
            
        return results
