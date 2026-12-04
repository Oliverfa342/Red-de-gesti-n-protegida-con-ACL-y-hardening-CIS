# Red de gestión protegida con ACL y hardening CIS — ITLA

**Video demostrativo en YouTube:** [Ver demostración del Laboratorio V3](https://youtu.be/3vNGxVOcD8Y)

**Estudiante:** Oliver Eliam Aquino Paulino  
**Matrícula:** 2024-1571  
**Asignatura:** Seguridad de Redes  
**Laboratorio:** V3 — 4 de diciembre de 2026  
**Plataforma:** GNS3; Cisco 7200 IOS 15.2; IOSvL2; Alpine Linux / NGINX; Windows 11; Python / Paramiko.

## 1. Objetivo
Implementar una red con VLAN de usuarios (10), servidores (20) y gestión (99); sustituir la VLAN nativa por 999; enrutamiento inter-VLAN y DHCP desde R1; bloquear HTTP y permitir HTTPS al servidor; evitar servidores DHCP no autorizados; proteger la administración mediante SSHv2 y ejecutar un script de auditoría y hardening inspirado en CIS.

## 2. Topología
![Esquema lógico de la topología y conexiones](evidencias/08_topologia_logica.svg)

**Conexiones reales:** R1 Fa0/0 → SW1 Gi0/0 (trunk); SW1 Gi0/1 → WEB-SRV-1 (VLAN 20); SW1 Gi0/2 → USER-PC-1 (VLAN 10); SW1 Gi0/3 → Cloud1/VMnet2, equipo administrador Windows (VLAN 99). NAT1 se utilizó únicamente para instalar paquetes y está desconectado de la LAN definitiva.

**Pendiente:** subir la captura original de GNS3 con el texto **Oliver Eliam Aquino Paulino — 2024-1571** anotado sobre la topología. La fotografía existente no contiene ese texto.

### Tabla de direccionamiento
| Dispositivo | Interfaz | Dirección IPv4 | Función |
|---|---|---|---|
| R1-1571 | Fa0/0.10 | 10.15.71.1/26 | Gateway VLAN 10 + DHCP |
| R1-1571 | Fa0/0.20 | 10.15.71.65/27 | Gateway VLAN 20 |
| R1-1571 | Fa0/0.99 | 10.15.71.97/27 | Gateway VLAN 99 |
| SW1-1571 | Vlan99 | 10.15.71.98/27 | Gestión del switch |
| USER-PC-1 | eth0 | 10.15.71.10/26 | IP DHCP observada |
| WEB-SRV-1 | eth0 | 10.15.71.70/27 | HTTP/HTTPS NGINX |
| PC administrador | Windows VMnet2 | 10.15.71.100/27 | Acceso SSH y automatización |

## 3. VLAN y enrutamiento
![Gráfico de la segmentación configurada](evidencias/09_segmentacion.svg)

En SW1 se crearon VLAN 10 (USUARIOS), 20 (SERVIDORES), 99 (GESTION), 998 (AISLAMIENTO) y 999 (NATIVA). Gi0/0 es un trunk 802.1Q con VLAN nativa 999. Ningún puerto de acceso activo permanece en VLAN 1; esta VLAN reservada de Cisco no se elimina físicamente. R1 realiza router-on-a-stick. USER-PC-1 obtuvo por DHCP 10.15.71.10 y completó pings a 10.15.71.1 y 10.15.71.70 sin pérdida.

## 4. ACL de la LAN
![Política de acceso web observada](evidencias/10_politica_http_https.svg)

La ACL extendida **ACL-USUARIOS**, aplicada de entrada en Fa0/0.10, deniega TCP/80 al servidor 10.15.71.70 desde la subred de usuarios, permite TCP/443 y permite el resto del tráfico IP. En las pruebas de USER-PC-1, HTTP falló y HTTPS respondió **HTTP/1.1 200 OK**. En R1 se observaron **1 match** de HTTP denegado y **12 matches** de HTTPS permitido. Faltan capturas directas de las dos pruebas curl y del contador ACL.

## 5. DHCP Snooping
![Representación de los puertos DHCP trusted y untrusted](evidencias/11_dhcp_snooping.svg)

DHCP Snooping quedó habilitado y operativo en VLAN 10, 20 y 99. El puerto Gi0/0 hacia R1 es el único confiable. Los demás puertos son no confiables y tienen limitación configurada. La captura original proporcionada registra **10.15.71.10, VLAN 10, Gi0/2**. La imagen original forma parte del [paquete de evidencias descargable desde la conversación]; está pendiente de incorporarse al repositorio.

## 6. Seguridad del plano de gestión
![Esquema de la ACL de gestión y SSHv2](evidencias/12_gestion_ssh.svg)

Ambos equipos mostraron **SSH Enabled - version 2.0** y el administrador Windows (10.15.71.100) pudo iniciar sesión por SSH. El hardening verifica las líneas VTY (SSH exclusivo, exec-timeout 5 0, access-class ACL-ADMIN), desactivación de servidores administrativos HTTP/HTTPS, bloqueo de 300 segundos por 3 fallos dentro de 60 segundos, registro de fallos, límite de 2 reintentos SSH y timeout SSH de 60 segundos. El IOS de laboratorio necesita algoritmos SSH heredados; no se recomiendan en producción. Faltan capturas directas de SSH y de una prueba negativa concluyente desde VLAN 10.

## 7. Script CIS: ANTES / DESPUÉS
![Comparación 5/13 y 3/13 contra 13/13 y 13/13](evidencias/13_comparacion_cis.svg)

| Equipo | Inicial | Después automático | Verificación final |
|---|---:|---:|---:|
| R1-1571 | 5/13 | 12/13 | **13/13** |
| SW1-1571 | 3/13 | 13/13 | **13/13** |
| Total | **8/26** | **25/26** | **26/26** |

El script ejecutado anunció **17 controles corregidos automáticamente**. Se realizó una corrección posterior de la búsqueda DNS en R1 y se ajustó la verificación para reconocer el formato real **no ip domain lookup**. Por eso la mejora neta es **18**, aunque el script original informó 17. La herramienta audita **13 controles locales inspirados en CIS por equipo**, no certifica el CIS Benchmark completo.

**Evidencias documentadas:** auditoría ANTES, ejecución del script, informe DESPUÉS y verificación final 26/26. Las capturas originales están incluidas en el PDF y el ZIP de entrega. La documentación Markdown siguiente es una transcripción de las capturas, no los archivos nativos del usuario.

- [Resultado ANTES — transcripción](informes/01_CIS_ANTES_transcripcion.md)
- [Resultado DESPUÉS — transcripción](informes/02_CIS_DESPUES_transcripcion.md)
- [Resumen](informes/03_RESUMEN_EVIDENCIAS.md)
- [Verificación final — transcripción](informes/04_CIS_VERIFICACION_FINAL_transcripcion.md)

## 8. Configuraciones, scripts y documentación
- [R1 — resumen documental sanitizado](configuraciones/R1-1571_resumen_sanitizado.cfg)
- [SW1 — resumen documental sanitizado](configuraciones/SW1-1571_resumen_sanitizado.cfg)
- [Control de evidencias y pendientes](docs/Registro_evidencias_y_pendientes.md)
- [Comandos de verificación por dispositivo](docs/Comandos_de_verificacion.md)
- [Script de auditoría y aplicación original](scripts/cis_v3_1571_compatible.py)
- [Verificador final de solo lectura](scripts/verificar_cis_v3_1571.py)
- [Dependencias Python](scripts/requirements.txt)
- [Informe técnico detallado](docs/Informe_tecnico_Laboratorio_V3.md)

**Pendientes para la versión definitiva:** reemplazar los archivos de configuraciones por las salidas reales y sanitizadas de **show running-config**, subir las capturas reales del PDF, y agregar el PDF final a la raíz. No se reutilizaron configuraciones del repositorio anterior de FortiGate.

## 9. Video y entrega
El profesor exige **video en YouTube de máximo 10 minutos**, con fecha y hora, cara, voz y pruebas en vivo de cada objetivo. El archivo **[OliverEliamAquinoPaulino_20241571_PF.txt](OliverEliamAquinoPaulino_20241571_PF.txt)** incluye en líneas separadas este repositorio y el enlace real del video.

**Repositorio:** https://github.com/Oliverfa342/Red-de-gesti-n-protegida-con-ACL-y-hardening-CIS  
**Video:** https://youtu.be/3vNGxVOcD8Y
