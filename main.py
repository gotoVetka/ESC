import os
import sys
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from textual.app import App
from textual.widgets import TabbedContent, TabPane

# Импортируем исправленные классы вкладок
from ui.tabs.encrypt_tab import EncryptTab
from ui.tabs.signing_tab import SigningTab
from ui.tabs.container_tab import ContainerTab
from logic.container_engine import ContainerEngine


class CryptoApp(App):
    
    CSS_PATH = "style.css"  
    BINDINGS = [("f2", "toggle_theme", "Сменить тему")]

    def action_toggle_theme(self) -> None:
        """Переключает тему приложения между темной и светлой по нажатию F2."""
        match(self.theme):
            case "textual-dark":
                self.theme = "textual-light"
            case "textual-light":
                self.theme = "textual-dark"
        self.notify(f"{self.theme} on")

    def compose(self):
        """Инициализация главного экрана приложения с вкладками."""
        # Создаем менеджер вкладок с уникальным ID для всего приложения
        with TabbedContent(id="main_tabs_manager"):
            
            # Вкладка 1: Шифрование
            with TabPane("Encryption", id="tab_pane_encrypt"):
                yield EncryptTab(id="encrypt_tab_instance")
                
            # Вкладка 2: Подпись
            with TabPane("Signing", id="tab_pane_signing"):
                yield SigningTab(id="signing_tab_instance")
                
            with TabPane("Containers", id="tab_pane_containers"):
                yield ContainerTab(id="container_tab_instance")

    def on_unmount(self):
        """Срабатывает автоматически при закрытии приложения."""
        print("\n[!] Shutdowning: saving and encrypting open containers...")
        results = ContainerEngine.umount_all()
        for mount_point, success, msg in results:
            print(f"  └ Folder {mount_point} successfully encrypted and deleted." if success else f"  └ Error with closing: {mount_point}: {msg}")

if __name__ == "__main__":
    app = CryptoApp()
    app.run()
