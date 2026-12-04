#!/usr/bin/env python3
"""Laboratorio V3 ITLA - auditoria inicial, hardening Cisco IOS y auditoria final.
Usar exclusivamente en los equipos de laboratorio administrados por el usuario.
Requiere: py -m pip install "paramiko==4.0.0" (Cisco IOS legacy)
"""
from __future__ import annotations

import getpass
import re
import sys
import time
from datetime import datetime
from pathlib import Path

try:
    import paramiko
except ImportError:
    sys.exit("Falta Paramiko. Ejecuta: py -m pip install \"paramiko==4.0.0\"")

# Paramiko >=5 elimina los algoritmos SHA-1 ofrecidos por el Cisco 7200.
# Limitar a la serie 4 para interoperar solamente con el laboratorio.
if int(paramiko.__version__.split(".")[0]) >= 5:
    sys.exit('Paramiko 5 o superior no es compatible con el SSH de R1. Ejecuta: py -m pip install "paramiko==4.0.0"')

ADMIN_IP = "10.15.71.100"
DEVICES = {
    "R1-1571": "10.15.71.97",
    "SW1-1571": "10.15.71.98",
}
OUT = Path("informes_CIS_V3")


def io(channel, command: str, timeout: float = 12, idle: float = .65) -> str:
    # Enviar un comando por vez evita desbordar la CLI de Cisco IOS.
    while channel.recv_ready():
        channel.recv(65535)
    channel.send(command + "\n")
    output = ""
    start, last_data = time.monotonic(), time.monotonic()
    received = False
    while time.monotonic() - start < timeout:
        if channel.recv_ready():
            output += channel.recv(65535).decode("utf-8", "replace")
            last_data, received = time.monotonic(), True
        elif received and time.monotonic() - last_data > idle:
            break
        else:
            time.sleep(.06)
    return output.replace("\r", "")


def connect(host: str, password: str):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, username="oliver", password=password, timeout=10,
                   auth_timeout=12, banner_timeout=12, look_for_keys=False,
                   allow_agent=False)
    local_ip = client.get_transport().sock.getsockname()[0]
    if local_ip != ADMIN_IP:
        client.close()
        raise RuntimeError(f"Conexion SSH desde {local_ip}, no desde {ADMIN_IP}. "
                           "Revisa la IP de VMnet2 antes de aplicar ACL de gestion.")
    chan = client.invoke_shell(width=220, height=70)
    time.sleep(.5)
    greeting = ""
    while chan.recv_ready():
        greeting += chan.recv(65535).decode("utf-8", "replace")
    if greeting.rstrip().endswith(">"):
        client.close()
        raise RuntimeError("La cuenta SSH no entra en modo privilegiado (#). "
                           "Comprueba 'username oliver privilege 15 ...'.")
    io(chan, "terminal length 0")
    io(chan, "terminal width 0")
    return client, chan


def running_config(chan) -> str:
    cfg = io(chan, "show running-config", timeout=30, idle=1.3)
    if "Building configuration" not in cfg and "Current configuration" not in cfg:
        raise RuntimeError("No se pudo leer show running-config por SSH.")
    return cfg


def vty_sections(cfg: str):
    return re.findall(r"(?m)^line vty\s+(\d+)(?:\s+(\d+))?\s*\n((?:[ \t]+[^\n]*\n)*)", cfg)


def audit(cfg: str) -> dict[str, bool]:
    vtys = vty_sections(cfg)
    def contains(pattern):
        return bool(re.search(pattern, cfg, flags=re.M | re.I))
    def all_vty(pattern):
        return bool(vtys) and all(re.search(pattern, b[2], flags=re.M | re.I) for b in vtys)
    return {
        "SSHv2 obligatorio": contains(r"^ip ssh version 2\s*$"),
        "Servidor HTTP de gestion deshabilitado": contains(r"^no ip http server\s*$"),
        "Servidor HTTPS de gestion deshabilitado": contains(r"^no ip http secure-server\s*$"),
        "Sin busquedas DNS de comandos": contains(r"^no ip domain-lookup\s*$"),
        "Marcas de tiempo en logs": contains(r"^service timestamps log datetime msec"),
        "Registro de inicios fallidos": contains(r"^login on-failure log\s*$"),
        "Bloqueo tras intentos fallidos": contains(r"^login block-for 300 attempts 3 within 60\s*$"),
        "Solo SSH en todas las lineas VTY": all_vty(r"^\s*transport input ssh\s*$"),
        "Timeout VTY de 5 minutos": all_vty(r"^\s*exec-timeout 5 0\s*$"),
        "Solo administrador autorizado por ACL VTY": (
            all_vty(r"^\s*access-class ACL-ADMIN in\s*$") and
            contains(r"^ip access-list standard ACL-ADMIN\s*$") and
            contains(r"^\s+permit (?:host )?10\.15\.71\.100\s*$")
        ),
        "Buffer de registros habilitado": contains(r"^logging buffered 16384"),
        "Limite de reintentos SSH": contains(r"^ip ssh authentication-retries 2\s*$"),
        "Timeout SSH 60 segundos": contains(r"^ip ssh time-out 60\s*$"),
    }


def harden(chan, cfg: str) -> list[str]:
    # No modificamos ACL-USUARIOS, el direccionamiento, VLAN ni DHCP Snooping.
    commands = [
        "configure terminal",
        "service timestamps log datetime msec",
        "no ip http server", "no ip http secure-server",
        "no ip domain-lookup", "login on-failure log",
        "login block-for 300 attempts 3 within 60",
        "logging buffered 16384", "ip ssh version 2",
        "ip ssh time-out 60", "ip ssh authentication-retries 2",
        "ip access-list standard ACL-ADMIN",
        f"permit host {ADMIN_IP}", "deny any log", "exit",
    ]
    vtys = vty_sections(cfg)
    ranges = [(a, b or a) for a, b, _ in vtys] or [("0", "4")]
    for first, last in ranges:
        commands.extend([
            f"line vty {first} {last}",
            "login local", "transport input ssh", "exec-timeout 5 0",
            "access-class ACL-ADMIN in", "exit",
        ])
    commands += ["end", "write memory"]
    issues = []
    for command in commands:
        response = io(chan, command, timeout=16)
        if any(m in response for m in ["% Invalid input", "% Incomplete command", "% Ambiguous command", "% Error"]):
            issues.append(f"{command}: {response.strip()[-280:]}")
        if "Overwrite the previous NVRAM configuration?" in response:
            io(chan, "")
    return issues


def markdown_report(title, audits: dict, issues=None):
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [f"# {title}", "", f"Fecha: {stamp}",
             "Practica: Laboratorio V3 - ITLA - 2024-1571", "",
             "Evaluacion automatica de controles de endurecimiento inspirados en CIS sobre la configuracion Cisco IOS; no es una certificacion CIS oficial.", ""]
    controls = list(next(iter(audits.values())))
    lines.extend(["| Control de seguridad | R1-1571 | SW1-1571 |", "|---|---|---|"])
    for control in controls:
        values = ["Cumple" if audits[name][control] else "No cumple" for name in DEVICES]
        lines.append(f"| {control} | {values[0]} | {values[1]} |")
    lines.append("")
    for name, data in audits.items():
        yes = sum(data.values())
        lines.append(f"**{name}: {yes}/{len(data)} controles cumplen.**")
    if issues:
        lines += ["", "## Comandos rechazados o advertencias"]
        for name, messages in issues.items():
            if messages:
                lines.append(f"### {name}")
                lines.extend(f"- \`{m}\`" for m in messages)
    return "\n".join(lines) + "\n"


def main():
    print("LABORATORIO V3 — Auditoria CIS antes y despues (R1 y SW1)")
    print("Este script solo modifica equipos de tu laboratorio GNS3.")
    print(f"Paramiko detectado: {paramiko.__version__}")
    print(f"Debes conectarte desde VMnet2 con IP {ADMIN_IP}.")
    pw = getpass.getpass("Contrasena SSH del usuario oliver (no se guarda): ")
    before, after, warnings = {}, {}, {}
    OUT.mkdir(parents=True, exist_ok=True)
    # Auditar AMBOS equipos antes de modificar cualquiera.
    for name, host in DEVICES.items():
        print(f"\n[{name}] Leyendo configuracion inicial ({host})...")
        client, chan = connect(host, pw)
        try:
            cfg = running_config(chan)
            before[name] = audit(cfg)
            print(f"  ANTES: {sum(before[name].values())}/{len(before[name])} controles cumplen")
        finally:
            client.close()
    (OUT / "01_CIS_ANTES.md").write_text(markdown_report("INFORME CIS - ANTES", before), encoding="utf-8")
    print("\nInforme ANTES guardado. Se aplicara el hardening a los DOS equipos.")
    reply = input("Escribe SI para aplicar y generar el DESPUES: ").strip().upper()
    if reply != "SI":
        print("Sin cambios. Informe ANTES disponible en informes_CIS_V3.")
        return
    for name, host in DEVICES.items():
        print(f"\n[{name}] Aplicando recomendaciones...")
        client, chan = connect(host, pw)
        try:
            cfg = running_config(chan)
            warnings[name] = harden(chan, cfg)
            after_cfg = running_config(chan)
            after[name] = audit(after_cfg)
            print(f"  DESPUES: {sum(after[name].values())}/{len(after[name])} controles cumplen")
            if warnings[name]:
                print(f"  ADVERTENCIA: {len(warnings[name])} comandos no aceptados (ver informe).")
        finally:
            client.close()
    (OUT / "02_CIS_DESPUES.md").write_text(markdown_report("INFORME CIS - DESPUES", after, warnings), encoding="utf-8")
    improved = sum((not before[n][c]) and after[n][c] for n in DEVICES for c in before[n])
    summary = ["# Resumen de hardening CIS V3", "", f"Controles corregidos en conjunto: **{improved}**", "",
               "| Equipo | Antes | Despues | Corregidos |", "|---|---:|---:|---:|"]
    for name in DEVICES:
        b, a = before[name], after[name]
        diff = sum(not b[k] and a[k] for k in b)
        summary.append(f"| {name} | {sum(b.values())}/{len(b)} | {sum(a.values())}/{len(a)} | {diff} |")
    summary += ["", "Los controles se evaluan a partir de la configuracion activa (show running-config).", ""]
    (OUT / "03_RESUMEN.md").write_text("\n".join(summary), encoding="utf-8")
    print("\nCOMPLETADO. Revisa los tres archivos Markdown en informes_CIS_V3.")
    print(f"Controles corregidos entre ambos equipos: {improved}")
    if any(warnings.values()):
        print("OJO: hubo comandos rechazados; revisa 02_CIS_DESPUES.md.")

if __name__ == "__main__":
    try:
        main()
    except (paramiko.SSHException, OSError, RuntimeError) as ex:
        sys.exit(f"ERROR: {ex}\nRevisa ping, SSH y la cuenta oliver antes de repetir.")
