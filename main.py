

import tkinter as tk
from tkinter import messagebox
from pathlib import Path
from datetime import datetime

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from cryptography.fernet import Fernet, InvalidToken


# ==================================================
# ENCRIPTA2027 V3 - CONFIGURACION
# ==================================================

APP_TITLE = "Encripta2027"

BASE_DIR = Path(__file__).resolve().parent
KEY_FILE = BASE_DIR / "clave_encripta2027.key"

BG = "#15191C"
PANEL = "#20272B"
BLACK = "#080D0A"

WHITE = "#FFFFFF"
GRAY = "#AAB0BB"

GREEN = "#00C853"
GREEN_DARK = "#008F45"
GREEN_BUTTON = "#087F43"
GREEN_HOVER = "#00A854"
GREEN_NEON = "#39FF14"

RED = "#FF4444"

SEPARADOR = "=" * 55


# ==================================================
# SEGURIDAD
# ==================================================

hasher = PasswordHasher()

if KEY_FILE.exists():

    key = KEY_FILE.read_bytes()

else:

    key = Fernet.generate_key()
    KEY_FILE.write_bytes(key)

cipher = Fernet(key)


# ==================================================
# FUNCIONES DE INTERFAZ
# ==================================================

def actualizar_estado(mensaje, color=GREEN_NEON):

    estado.config(
        text=mensaje,
        fg=color
    )


def mostrar_resultado(titulo, contenido):

    resultado.config(state="normal")

    resultado.delete("1.0", tk.END)

    resultado.insert(
        tk.END,
        titulo + "\n"
    )

    resultado.insert(
        tk.END,
        SEPARADOR + "\n\n"
    )

    resultado.insert(
        tk.END,
        contenido
    )

    resultado.see("1.0")

    resultado.config(state="disabled")


def obtener_contenido_resultado():

    """
    Extrae el contenido real del panel.
    Evita errores con el separador de 55 caracteres.
    """

    texto = resultado.get(
        "1.0",
        tk.END
    ).strip()

    if not texto:
        return ""

    lineas = texto.splitlines()

    for i, linea in enumerate(lineas):

        if linea.strip() == SEPARADOR:

            return "\n".join(
                lineas[i + 1:]
            ).strip()

    return texto


def registrar_operacion(mensaje):

    hora = datetime.now().strftime("%H:%M:%S")

    historial.config(state="normal")

    historial.insert(
        tk.END,
        f"[{hora}] {mensaje}\n"
    )

    historial.see(tk.END)

    historial.config(state="disabled")


def obtener_contrasena():

    password = entrada_password.get()

    if not password:

        messagebox.showwarning(
            "Encripta2027",
            "Ingresa una contraseña."
        )

        return None

    return password


def copiar_resultado():

    texto = resultado.get(
        "1.0",
        tk.END
    ).strip()

    if not texto:

        actualizar_estado(
            "NO HAY RESULTADOS PARA COPIAR",
            RED
        )

        return

    root.clipboard_clear()

    root.clipboard_append(texto)

    root.update()

    actualizar_estado(
        "RESULTADO COPIADO",
        GREEN_NEON
    )

    registrar_operacion(
        "Resultado copiado"
    )


def limpiar():

    entrada_password.delete(
        0,
        tk.END
    )

    mostrar_resultado(
        "SISTEMA LISTO",
        "Los resultados aparecerán aquí."
    )

    actualizar_estado(
        "SISTEMA LISTO",
        GREEN_NEON
    )

    registrar_operacion(
        "Campos limpiados"
    )


def alternar_password():

    if entrada_password.cget("show") == "*":

        entrada_password.config(
            show=""
        )

        boton_ver.config(
            text="OCULTAR"
        )

    else:

        entrada_password.config(
            show="*"
        )

        boton_ver.config(
            text="VER"
        )


# ==================================================
# ARGON2ID - GENERAR HASH
# ==================================================

def generar_hash():

    password = obtener_contrasena()

    if password is None:
        return

    try:

        hashed = hasher.hash(password)

        mostrar_resultado(
            "HASH ARGON2ID GENERADO",
            hashed
        )

        actualizar_estado(
            "HASH GENERADO CORRECTAMENTE",
            GREEN_NEON
        )

        registrar_operacion(
            "Hash Argon2id generado"
        )

    except Exception as error:

        actualizar_estado(
            "ERROR AL GENERAR HASH",
            RED
        )

        messagebox.showerror(
            "Error",
            str(error)
        )


# ==================================================
# ARGON2ID - VERIFICAR HASH
# ==================================================

def verificar_hash():

    password = obtener_contrasena()

    if password is None:
        return

    hashed = obtener_contenido_resultado()

    if not hashed.startswith("$argon2"):

        actualizar_estado(
            "NO SE ENCONTRO UN HASH ARGON2ID",
            RED
        )

        registrar_operacion(
            "Verificación cancelada: hash no encontrado"
        )

        return

    try:

        hasher.verify(
            hashed,
            password
        )

        mostrar_resultado(
            "VERIFICACION EXITOSA",
            "CONTRASEÑA CORRECTA\n\n"
            "La contraseña coincide con el hash Argon2id."
        )

        actualizar_estado(
            "CONTRASEÑA CORRECTA",
            GREEN_NEON
        )

        registrar_operacion(
            "Contraseña verificada correctamente"
        )

    except VerifyMismatchError:

        mostrar_resultado(
            "VERIFICACION FALLIDA",
            "CONTRASEÑA INCORRECTA\n\n"
            "La contraseña no coincide con el hash."
        )

        actualizar_estado(
            "CONTRASEÑA INCORRECTA",
            RED
        )

        registrar_operacion(
            "Contraseña incorrecta"
        )

    except VerificationError:

        mostrar_resultado(
            "ERROR",
            "El hash no es válido."
        )

        actualizar_estado(
            "HASH INVALIDO",
            RED
        )

    except Exception as error:

        messagebox.showerror(
            "Error",
            str(error)
        )


# ==================================================
# FERNET - ENCRIPTAR
# ==================================================

def encriptar():

    password = obtener_contrasena()

    if password is None:
        return

    try:

        encrypted = cipher.encrypt(
            password.encode("utf-8")
        )

        token = encrypted.decode("utf-8")

        mostrar_resultado(
            "CONTRASEÑA ENCRIPTADA - FERNET",
            token
        )

        actualizar_estado(
            "ENCRIPTACION COMPLETADA",
            GREEN_NEON
        )

        registrar_operacion(
            "Contraseña encriptada con Fernet"
        )

    except Exception as error:

        messagebox.showerror(
            "Error",
            str(error)
        )


# ==================================================
# FERNET - DESENCRIPTAR
# ==================================================

def desencriptar():

    # Obtener directamente el token del panel.
    token = obtener_contenido_resultado()

    if not token:

        actualizar_estado(
            "NO HAY CONTENIDO PARA DESENCRIPTAR",
            RED
        )

        registrar_operacion(
            "Desencriptación cancelada: panel vacío"
        )

        return

    # Eliminar espacios y saltos de línea.
    token = token.strip()

    # Comprobar que sea un token Fernet.
    if not token.startswith("gAAAA"):

        actualizar_estado(
            "NO SE ENCONTRO UN TEXTO CIFRADO",
            RED
        )

        registrar_operacion(
            "Desencriptación cancelada: token no encontrado"
        )

        return

    try:

        # DESENCRIPTAR TOKEN
        decrypted = cipher.decrypt(
            token.encode("utf-8")
        )

        # RECUPERAR CONTRASEÑA ORIGINAL
        password_original = decrypted.decode("utf-8")

        # MOSTRAR CONTRASEÑA DESENCRIPTADA
        mostrar_resultado(
            "CONTRASEÑA ORIGINAL RECUPERADA",
            "CONTRASEÑA DESENCRIPTADA:\n\n"
            + password_original
        )

        # COLOCAR CONTRASEÑA EN EL CAMPO DE ENTRADA
        entrada_password.delete(
            0,
            tk.END
        )

        entrada_password.insert(
            0,
            password_original
        )

        # MOSTRAR CONTRASEÑA EN EL CAMPO
        entrada_password.config(
            show=""
        )

        boton_ver.config(
            text="OCULTAR"
        )

        # ESTADO
        actualizar_estado(
            "CONTRASEÑA RECUPERADA CORRECTAMENTE",
            GREEN_NEON
        )

        registrar_operacion(
            "Contraseña recuperada correctamente"
        )

    except (InvalidToken, ValueError):

        mostrar_resultado(
            "ERROR DE DESENCRIPTACION",
            "El texto cifrado es inválido o la clave no coincide."
        )

        actualizar_estado(
            "ERROR DE DESENCRIPTACION",
            RED
        )

        registrar_operacion(
            "Error al recuperar contraseña"
        )

    except Exception as error:

        actualizar_estado(
            "ERROR INESPERADO",
            RED
        )

        messagebox.showerror(
            "Error",
            str(error)
        )


# ==================================================
# FUNCION BOTONES
# ==================================================

def crear_boton(parent, texto, comando):

    return tk.Button(
        parent,
        text=texto,
        command=comando,
        font=("Segoe UI", 12, "bold"),
        bg=GREEN_BUTTON,
        fg=WHITE,
        activebackground=GREEN_HOVER,
        activeforeground=WHITE,
        relief="flat",
        cursor="hand2",
        pady=13,
        bd=0
    )


# ==================================================
# VENTANA PRINCIPAL
# ==================================================

root = tk.Tk()

root.title(APP_TITLE)

root.geometry("1000x950")

root.minsize(850, 750)

root.configure(bg=BG)


# ==================================================
# ENCABEZADO
# ==================================================

tk.Label(
    root,
    text="Encripta2027",
    font=("Segoe UI", 38, "bold"),
    bg=BG,
    fg=WHITE
).pack(pady=(18, 3))


tk.Label(
    root,
    text="PROTECCION Y SEGURIDAD DE CONTRASEÑAS",
    font=("Segoe UI", 12, "bold"),
    bg=BG,
    fg=GREEN_NEON
).pack(pady=(0, 15))


# ==================================================
# PANEL PRINCIPAL
# ==================================================

panel = tk.Frame(
    root,
    bg=PANEL,
    padx=25,
    pady=18
)

panel.pack(
    fill="x",
    padx=45,
    pady=5
)


tk.Label(
    panel,
    text="INGRESAR CONTRASEÑA",
    font=("Segoe UI", 13, "bold"),
    bg=PANEL,
    fg=WHITE
).pack(anchor="w")


entrada_password = tk.Entry(
    panel,
    font=("Segoe UI", 17),
    bg="#30383D",
    fg=WHITE,
    insertbackground=GREEN_NEON,
    relief="flat",
    show="*"
)

entrada_password.pack(
    fill="x",
    ipady=12,
    pady=(8, 5)
)


boton_ver = tk.Button(
    panel,
    text="VER",
    command=alternar_password,
    font=("Segoe UI", 10, "bold"),
    bg=GREEN_BUTTON,
    fg=WHITE,
    activebackground=GREEN_HOVER,
    activeforeground=WHITE,
    relief="flat",
    cursor="hand2",
    padx=20,
    pady=7
)

boton_ver.pack(
    anchor="e",
    pady=(0, 10)
)


# ==================================================
# BOTONES DE OPERACIONES
# ==================================================

tk.Label(
    panel,
    text="SEGURIDAD HASH - ARGON2ID",
    font=("Segoe UI", 12, "bold"),
    bg=PANEL,
    fg=GREEN_NEON
).pack(anchor="w", pady=(5, 7))


crear_boton(
    panel,
    "GENERAR HASH",
    generar_hash
).pack(fill="x", pady=3)


crear_boton(
    panel,
    "VERIFICAR CONTRASEÑA",
    verificar_hash
).pack(fill="x", pady=3)


tk.Label(
    panel,
    text="CIFRADO REVERSIBLE - FERNET",
    font=("Segoe UI", 12, "bold"),
    bg=PANEL,
    fg=GREEN_NEON
).pack(anchor="w", pady=(13, 7))


crear_boton(
    panel,
    "ENCRIPTAR CONTRASEÑA",
    encriptar
).pack(fill="x", pady=3)


crear_boton(
    panel,
    "DESENCRIPTAR CONTRASEÑA",
    desencriptar
).pack(fill="x", pady=3)


# ==================================================
# PANEL DE RESULTADOS SIEMPRE VISIBLE
# ==================================================

tk.Label(
    root,
    text="PANEL DE RESULTADOS",
    font=("Segoe UI", 15, "bold"),
    bg=BG,
    fg=GREEN_NEON
).pack(anchor="w", padx=48, pady=(12, 5))


frame_resultado = tk.Frame(
    root,
    bg=BLACK,
    highlightbackground=GREEN,
    highlightthickness=2
)

frame_resultado.pack(
    fill="both",
    expand=True,
    padx=45,
    pady=5
)


scroll_resultado = tk.Scrollbar(
    frame_resultado
)

scroll_resultado.pack(
    side="right",
    fill="y"
)


resultado = tk.Text(
    frame_resultado,
    height=7,
    font=("Consolas", 13, "bold"),
    bg=BLACK,
    fg=GREEN_NEON,
    insertbackground=GREEN_NEON,
    relief="flat",
    wrap="word",
    padx=15,
    pady=12,
    yscrollcommand=scroll_resultado.set
)

resultado.pack(
    side="left",
    fill="both",
    expand=True
)

scroll_resultado.config(
    command=resultado.yview
)


resultado.insert(
    tk.END,
    "SISTEMA LISTO\n\n"
    "Los resultados de tus operaciones aparecerán aquí."
)

resultado.config(
    state="disabled"
)


# ==================================================
# ESTADO
# ==================================================

estado = tk.Label(
    root,
    text="SISTEMA LISTO",
    font=("Segoe UI", 12, "bold"),
    bg=BG,
    fg=GREEN_NEON
)

estado.pack(pady=8)


# ==================================================
# HISTORIAL DE OPERACIONES
# ==================================================

tk.Label(
    root,
    text="REGISTRO DE ACTIVIDAD",
    font=("Segoe UI", 11, "bold"),
    bg=BG,
    fg=GREEN_NEON
).pack(anchor="w", padx=48, pady=(3, 4))


frame_historial = tk.Frame(
    root,
    bg=BLACK,
    highlightbackground=GREEN_DARK,
    highlightthickness=1
)

frame_historial.pack(
    fill="x",
    padx=45,
    pady=3
)


historial = tk.Text(
    frame_historial,
    height=3,
    font=("Consolas", 10),
    bg=BLACK,
    fg=GREEN_NEON,
    relief="flat",
    wrap="word",
    padx=10,
    pady=8
)

historial.pack(
    fill="both",
    expand=True
)

historial.config(
    state="disabled"
)


# ==================================================
# BOTONES INFERIORES
# ==================================================

crear_boton(
    root,
    "COPIAR RESULTADO",
    copiar_resultado
).pack(
    fill="x",
    padx=45,
    pady=3
)


crear_boton(
    root,
    "LIMPIAR",
    limpiar
).pack(
    fill="x",
    padx=45,
    pady=3
)


# ==================================================
# PIE DE PAGINA
# ==================================================

tk.Label(
    root,
    text="ENCRIPTA2027 | ARGON2ID + FERNET",
    font=("Segoe UI", 9, "bold"),
    bg=BG,
    fg=GREEN_NEON
).pack(pady=8)


# ==================================================
# INICIAR APLICACION
# ==================================================

root.mainloop()
