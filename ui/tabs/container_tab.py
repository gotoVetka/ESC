import os
from textual import on, work
from textual.containers import Horizontal, Vertical
from textual.widgets import (DirectoryTree, Input, Button, Log, Label, RadioSet, RadioButton)
from logic.container_engine import ContainerEngine


class ContainerTab(Vertical):
    def compose(self):
        with Horizontal():
            # Левая колонка: Проводник (Префикс: cnt_)
            with Vertical(id="cnt_tree_container"):
                yield Label("files", classes="tab-title")
                with Horizontal(id="cnt_nav_bar"):
                    yield Button("Up", id="cnt_btn_up", variant="default")
                    yield Input(placeholder="Path to container file", id="container_path_input")

                yield DirectoryTree("/", id="cnt_file_tree")
                yield Label("Selected path: [nothing]", id="cnt_selected_label")

            # Правая колонка: Параметры
            with Vertical(id="cnt_settings_container"):
                yield Label("Container management (Native)", classes="tab-title")
                
                with RadioSet(id="container_action_type"):
                    yield RadioButton("Create container", id="mode_create", value=True)
                    yield RadioButton("Mount container as folder", id="mode_mount")
                    yield RadioButton("Unmount and Hide", id="mode_umount")

                yield Input(placeholder="Container Password (AES-256)", id="container_pwd", password=True)
                yield Input(placeholder="Max container size Mb", id="container_size", value="50")
                yield Input(placeholder="Mount point(where folder will be)", id="mount_point_input", value="./secure_zone")

                yield Button("Execute operation", variant="success", id="execute_container_btn")
                yield Log(id="container_log")

    # --- НАВИГАЦИЯ ---

    @on(Input.Submitted, "#container_path_input")
    def handle_manual_path(self, event: Input.Submitted):
        user_path = event.value.strip()
        self.selected_path = user_path
        if os.path.isdir(user_path):
            self.query_one("#cnt_file_tree").path = user_path
        else:
            parent = os.path.dirname(user_path)
            if os.path.exists(parent):
                self.query_one("#cnt_file_tree").path = parent
        self.query_one("#cnt_selected_label").update(f"Path: [b]{user_path}[/b]")

    @on(DirectoryTree.FileSelected, "#cnt_file_tree")
    def handle_file_selected(self, event: DirectoryTree.FileSelected):
        self.selected_path = str(event.path)
        self.query_one("#container_path_input").value = self.selected_path
        self.query_one("#cnt_selected_label").update(f"File: [b]{os.path.basename(self.selected_path)}[/b]")

    @on(DirectoryTree.DirectorySelected, "#cnt_file_tree")
    def handle_dir_selected(self, event: DirectoryTree.DirectorySelected):
        self.selected_path = str(event.path)
        self.query_one("#cnt_file_tree").path = self.selected_path
        suggested_path = os.path.join(self.selected_path, "vault.enc")
        self.query_one("#container_path_input").value = suggested_path
        self.query_one("#cnt_selected_label").update(f"Folder for container: [b]{os.path.basename(self.selected_path)}[/b]")

    @on(Button.Pressed, "#cnt_btn_up")
    def go_up(self):
        current_path = self.query_one("#cnt_file_tree").path
        parent_path = os.path.dirname(current_path)
        if os.path.exists(parent_path):
            self.query_one("#cnt_file_tree").path = parent_path
            self.query_one("#container_path_input").value = os.path.join(parent_path, "vault.enc")

    # --- УПРАВЛЕНИЕ ДОСТУПНОСТЬЮ ПОЛЕЙ ---

    @on(RadioSet.Changed, "#container_action_type")
    def toggle_inputs(self, event: RadioSet.Changed):
        mode_create = self.query_one("#mode_create").value
        mode_umount = self.query_one("#mode_umount").value

        self.query_one("#container_size").disabled = not mode_create
        self.query_one("#container_pwd").disabled = mode_umount
        self.query_one("#container_path_input").disabled = mode_umount

    # --- КЛИК ПО КНОПКЕ ДЕЙСТВИЯ ---

    @on(Button.Pressed, "#execute_container_btn")
    @work(thread=True)
    def handle_execution(self):
        log = self.query_one("#container_log")
        
        filepath = self.query_one("#container_path_input").value.strip()
        password = self.query_one("#container_pwd").value
        mount_point = self.query_one("#mount_point_input").value.strip()

        mode_create = self.query_one("#mode_create").value
        mode_mount = self.query_one("#mode_mount").value
        mode_umount = self.query_one("#mode_umount").value

        if not mode_umount and not filepath:
            self.app.notify("Select path to container!", severity="error")
            return
        if not mode_umount and not password:
            self.app.notify("Password!", severity="error")
            return
        if not mount_point:
            self.app.notify("Select mount point!", severity="error")
            return

        if mode_create:
            size_str = self.query_one("#container_size").value
            if not size_str.isdigit():
                self.app.notify("Size must be a number!", severity="error")
                return
            log.write_line(f"New contaner : {os.path.basename(filepath)}...")
            success, msg = ContainerEngine.create_container(filepath, password, int(size_str))
            
        elif mode_mount:
            log.write_line(f"Decryption and opening of the folder at {mount_point}...")
            success, msg = ContainerEngine.mount_container(filepath, password, mount_point)
            
        elif mode_umount:
            log.write_line(f"Sync changes and close a folder {mount_point}...")
            success, msg = ContainerEngine.umount_container(mount_point)
        log.write_line(f"{msg}")
        self.app.notify( "Success!" if success else f"Error: {msg}", severity="error")
        self.app.call_from_thread(self.query_one("#cnt_file_tree").reload)
