import os
from textual import on, work
from textual.containers import Horizontal, Vertical
from textual.widgets import (DirectoryTree, Input, Button, ProgressBar,
                             Log, Label, Select, RadioSet, RadioButton, Checkbox)
from logic.encryptor import CryptoEngine


class EncryptTab(Vertical):
    def compose(self):
        with Horizontal():
            # Левая колонка: Навигация (Префикс: enc_)
            with Vertical(id="enc_tree_container"):
                yield Label("Files", classes="tab-title")
                with Horizontal(id="enc_nav_bar"):
                    yield Button("Up", id="enc_btn_up", variant="default")
                    yield Input(placeholder="Enter path and press Enter", id="current_dir_label")

                yield DirectoryTree("/", id="enc_file_tree")
                yield Label("Selected: [nothing]", id="enc_selected_label")

            # Правая колонка: Настройки
            with Vertical(id="settings_container"):
                yield Label("Settings", classes="tab-title")
                yield Select([("AES-256 (Password)", "aes"), ("RSA (Key file)", "rsa")],
                             value="aes", id="algo_select")
                
                with Horizontal(id="rsa_tools_block"):
                    yield Input(placeholder="Password or rsa key file", id="secret_input")
                    yield Button("Keys generate", id="btn_gen_keys", variant="default")

                with RadioSet(id="action_type"):
                    yield RadioButton("Encrypt", id="do_encrypt", value=True)
                    yield RadioButton("Decrypt", id="do_decrypt")

                # yield Checkbox("Заменять оригиналы", id="replace_file")
                yield Button("Execute", variant="success", id="run_btn")
                yield ProgressBar(total=100, id="progress", show_eta=True)
                yield Log(id="log")

    # --- НАВИГАЦИЯ ---

    @on(Input.Submitted, "#current_dir_label")
    def handle_manual_path(self, event: Input.Submitted):
        user_path = event.value.strip()
        if not os.path.exists(user_path):
            self.app.notify("The specified path does not exist!", severity="error")
            return

        self.selected_path = user_path
        if os.path.isdir(user_path):
            self.query_one("#enc_file_tree").path = user_path
            self.query_one("#enc_selected_label").update(f"Folder: [b]{os.path.basename(user_path) or user_path}[/b]")
        else:
            parent_dir = os.path.dirname(user_path)
            if os.path.exists(parent_dir):
                self.query_one("#enc_file_tree").path = parent_dir
            self.query_one("#enc_selected_label").update(f"File: [b]{os.path.basename(user_path)}[/b]")

    @on(DirectoryTree.FileSelected, "#enc_file_tree")
    def handle_file_selected(self, event: DirectoryTree.FileSelected):
        self.selected_path = str(event.path)
        self.query_one("#current_dir_label").value = self.selected_path
        self.query_one("#enc_selected_label").update(f"File: [b]{os.path.basename(self.selected_path)}[/b]")

    @on(DirectoryTree.DirectorySelected, "#enc_file_tree")
    def handle_dir_selected(self, event: DirectoryTree.DirectorySelected):
        new_path = str(event.path)
        self.query_one("#enc_file_tree").path = new_path
        self.query_one("#current_dir_label").value = new_path
        self.selected_path = new_path
        self.query_one("#enc_selected_label").update(f"Folder: [b]{os.path.basename(new_path) or new_path}[/b]")

    @on(Button.Pressed, "#enc_btn_up")
    def go_up(self):
        current_path = self.query_one("#enc_file_tree").path
        parent_path = os.path.dirname(current_path)
        if os.path.exists(parent_path):
            self.query_one("#enc_file_tree").path = parent_path
            self.query_one("#current_dir_label").value = parent_path
            self.selected_path = parent_path
            self.query_one("#enc_selected_label").update(f"Folder: [b]{os.path.basename(parent_path) or parent_path}[/b]")

    # --- ГЕНЕРАЦИЯ КЛЮЧЕЙ RSA ---

    @on(Button.Pressed, "#btn_gen_keys")
    def generate_keys(self):
        current_dir = self.query_one("#enc_file_tree").path
        try:
            priv, pub = CryptoEngine.generate_rsa_keys(current_dir)
            self.query_one("#log").write_line(f"Keys created at: {current_dir}")
            self.query_one("#log").write_line(f"  └ Public: {os.path.basename(pub)}")
            self.query_one("#log").write_line(f"  └ Private: {os.path.basename(priv)}")
            self.app.notify("RSA keys successfully created!")
            self.query_one("#enc_file_tree").reload()
        except Exception as e:
            self.app.notify(f"Generation errot: {e}", severity="error")

    # --- ЛОГИКА ОБРАБОТКИ ---

    @on(Button.Pressed, "#run_btn")
    @work(thread=True)
    def start_process(self):
        log = self.query_one("#log")
        bar = self.query_one("#progress")

        manual_path = self.query_one("#current_dir_label").value.strip()
        if manual_path and os.path.exists(manual_path):
            self.selected_path = manual_path

        path = getattr(self, "selected_path", None)
        if not path or not os.path.exists(path):
            self.app.notify("Select the correct file or folder!", severity="error")
            return

        queue = []
        if os.path.isdir(path):
            for r, _, fs in os.walk(path):
                for f in fs:
                    queue.append(os.path.join(r, f))
        else:
            queue = [path]

        if not queue:
            log.write_line("⚠ Папка пуста.")
            return

        algo = self.query_one("#algo_select").value
        secret = self.query_one("#secret_input").value
        # replace = self.query_one("#replace_file").value
        replace = True
        is_encrypt = self.query_one("#do_encrypt").value

        if algo == "rsa" and (not secret or not os.path.exists(secret)):
            self.app.notify("Select the correct path to RSA key!", severity="error")
            return

        for i, f_path in enumerate(queue):
            try:
                if is_encrypt and (f_path.lower().endswith(".aes") or f_path.lower().endswith(".rsa")):
                    continue

                if algo == "aes":
                    if is_encrypt:
                        CryptoEngine.aes_encrypt(f_path, secret, replace)
                    else:
                        CryptoEngine.aes_decrypt(f_path, secret, replace)
                else:  # RSA
                    if is_encrypt:
                        result = CryptoEngine.rsa_encrypt(f_path, secret, replace)
                        if result is None:
                            log.write_line(f"Key file skipped: {os.path.basename(f_path)}")
                            continue
                    else:
                        CryptoEngine.rsa_decrypt(f_path, secret, replace)

                progress = int(((i + 1) / len(queue)) * 100)
                self.app.call_from_thread(setattr, bar, "progress", progress)
                log.write_line(f"Processed: {os.path.basename(f_path)}")
            except Exception as e:
                log.write_line(f"Error: {os.path.basename(f_path)}: {e}")

        self.app.call_from_thread(self.query_one("#enc_file_tree").reload)
        self.app.notify("Op finished!")
