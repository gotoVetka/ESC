import os
from textual import on, work
from textual.containers import Horizontal, Vertical
from textual.widgets import (DirectoryTree, Input, Button, Log, Label, RadioSet, RadioButton)
from logic.signing_engine import SigningEngine


class SigningTab(Vertical):
    def compose(self):
        with Horizontal():
            # Левая колонка: Навигация (Префикс: sign_)
            with Vertical(id="sign_tree_container"):
                yield Label("Files", classes="tab-title")
                with Horizontal(id="sign_nav_bar"):
                    yield Button("Up", id="sign_btn_up", variant="default")
                    yield Input(placeholder="Путь к объекту", id="sign_path_input")

                yield DirectoryTree("/", id="sign_file_tree")
                yield Label("Selected: [nothing]", id="sign_selected_label")

            # Правая колонка: Настройки
            with Vertical(id="sign_settings_container"):
                yield Label("Digital sign (Manifesto)", classes="tab-title")
                
                with RadioSet(id="sign_action_type"):
                    yield RadioButton("Create sign (.sig)", id="mode_sign", value=True)
                    yield RadioButton("Check sign", id="mode_verify")

                yield Input(placeholder="RSA Key (Private / Public)", id="key_file_input")
                yield Input(placeholder="Author or Owner", id="owner_input")
                
                yield Button("Execute operation", variant="success", id="execute_sign_btn")
                yield Log(id="sign_log")

    # --- НАВИГАЦИЯ И ВЗАИМОДЕЙСТВИЕ С ДЕРЕВОМ ---

    @on(Input.Submitted, "#sign_path_input")
    def handle_manual_path(self, event: Input.Submitted):
        user_path = event.value.strip()
        if not os.path.exists(user_path):
            self.app.notify("The specified path does not exist!", severity="error")
            return
            
        self.selected_path = user_path
        if os.path.isdir(user_path):
            self.query_one("#sign_file_tree").path = user_path
            self.query_one("#sign_selected_label").update(f"Папка: [b]{os.path.basename(user_path) or user_path}[/b]")
        else:
            parent = os.path.dirname(user_path)
            if os.path.exists(parent):
                self.query_one("#sign_file_tree").path = parent
            self.query_one("#sign_selected_label").update(f"File: [b]{os.path.basename(user_path)}[/b]")

    @on(DirectoryTree.FileSelected, "#sign_file_tree")
    def handle_file_selected(self, event: DirectoryTree.FileSelected):
        self.selected_path = str(event.path)
        self.query_one("#sign_path_input").value = self.selected_path
        self.query_one("#sign_selected_label").update(f"File: [b]{os.path.basename(self.selected_path)}[/b]")

    @on(DirectoryTree.DirectorySelected, "#sign_file_tree")
    def handle_dir_selected(self, event: DirectoryTree.DirectorySelected):
        self.selected_path = str(event.path)
        self.query_one("#sign_file_tree").path = self.selected_path
        self.query_one("#sign_path_input").value = self.selected_path
        self.query_one("#sign_selected_label").update(f"Folder: [b]{os.path.basename(self.selected_path) or self.selected_path}[/b]")

    @on(Button.Pressed, "#sign_btn_up")
    def go_up(self):
        current_path = self.query_one("#sign_file_tree").path
        parent_path = os.path.dirname(current_path)
        if os.path.exists(parent_path):
            self.query_one("#sign_file_tree").path = parent_path
            self.query_one("#sign_path_input").value = parent_path

    @on(RadioSet.Changed, "#sign_action_type")
    def toggle_owner_input(self, event: RadioSet.Changed):
        mode_sign = self.query_one("#mode_sign").value
        self.query_one("#owner_input").disabled = not mode_sign

    # --- ЛОГИКА ОБРАБОТКИ ---

    @on(Button.Pressed, "#execute_sign_btn")
    @work(thread=True)
    def handle_execution(self):
        log = self.query_one("#sign_log")
        
        target_path = self.query_one("#sign_path_input").value.strip()
        key_path = self.query_one("#key_file_input").value.strip()
        owner_name = self.query_one("#owner_input").value.strip() or "Не указан"
        
        mode_sign = self.query_one("#mode_sign").value

        if not target_path or not os.path.exists(target_path):
            self.app.notify("Enter existing file or path!", severity="error")
            return
        if not key_path or not os.path.exists(key_path):
            self.app.notify("Select the correct file or folder!", severity="error")
            return

        if mode_sign:
            files_to_sign = []
            if os.path.isdir(target_path):
                manifest_output = os.path.join(target_path, "manifest.sig")
                for root, _, files in os.walk(target_path):
                    for file in files:
                        if file not in ["private_key.pem", "public_key.pem", "manifest.sig"]:
                            files_to_sign.append(os.path.join(root, file))
            else:
                manifest_output = target_path + ".sig"
                files_to_sign = [target_path]

            log.write_line(f"Creating manifesto file for {len(files_to_sign)} files...")
            success, msg = SigningEngine.create_signature(files_to_sign, key_path, manifest_output, owner_name)
            log.write_line(f"{msg}")
            self.app.notify("Created successfully!" if success else f"Creation error: {msg}", severity="error")

        else:
            if os.path.isdir(target_path):
                manifest_sig = os.path.join(target_path, "manifest.sig")
                working_dir = target_path
            else:
                manifest_sig = target_path
                working_dir = os.path.dirname(target_path)

            if not os.path.basename(manifest_sig).endswith(".sig"):
                self.app.notify("Select man file (*.sig)!", severity="error")
                return

            log.write_line(f"Checking sign {os.path.basename(manifest_sig)}...")
            success, report_lines = SigningEngine.verify_signature(manifest_sig, key_path, working_dir)

            for line in report_lines:
                log.write_line(line)

            if success:
                self.app.notify("Success! Everything fine, nothing ever happen")
            else:
                self.app.notify("! Something has changed!", severity="warning")

        self.app.call_from_thread(self.query_one("#sign_file_tree").reload)
