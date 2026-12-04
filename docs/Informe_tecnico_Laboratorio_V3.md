# Informe técnico · Red de gestión protegida con ACL y hardening CIS

**Oliver Eliam Aquino Paulino | Matrícula 2024-1571 | ITLA — Seguridad de Redes**

## 1. Propósito y topología
Implementación en GNS3 con R1 Cisco 7200, SW1 IOSvL2, WEB-SRV-1 Alpine / NGINX, USER-PC-1 Alpine y Windows 11 conectado mediante Cloud1/VMnet2. NAT1 solo se usó temporalmente para instalar paquetes.

![Topología lógica](../evidencias/08_topologia_logica.svg)

## 2. Direccionamiento
| Equipo | IP/prefijo | VLAN / uso |
|---|---|---|
| R1 Fa0/0.10 | 10.15.71.1/26 | Usuarios 10, DHCP |
| R1 Fa0/0.20 | 10.15.71.65/27 | Servidores 20 |
| R1 Fa0/0.99 | 10.15.71.97/27 | Gestión 99 |
| SW1 Vlan99 | 10.15.71.98/27 | Gestión 99 |
| WEB-SRV-1 | 10.15.71.70/27 | Servidores 20 |
| USER-PC-1 | 10.15.71.10/26 | DHCP usuarios 10 |
| Windows VMnet2 | 10.15.71.100/27 | PC administrador 99 |

## 3. Segmentación y DHCP
VLAN 10 USUARIOS, 20 SERVIDORES, 99 GESTION, 998 AISLAMIENTO, 999 NATIVA. Gi0/0 del switch es trunk dot1Q con nativa 999. El router enruta entre las VLAN mediante subinterfaces. USER-PC-1 obtuvo IP 10.15.71.10 por DHCP de R1 (10.15.71.1). Pings al gateway y servidor: 3/3 recibidos.

![Segmentación](../evidencias/09_segmentacion.svg)

## 4. ACL HTTP y HTTPS
La ACL-USUARIOS aplicada en R1 Fa0/0.10 deniega TCP/80 desde VLAN 10 hacia 10.15.71.70, permite TCP/443 y después el resto del tráfico. El ensayo con curl demostró HTTP fallido y HTTPS HTTP/1.1 200 OK. R1 registró 1 match de HTTP denegado y 12 matches de HTTPS permitido (antes de reiniciar).

![Política ACL](../evidencias/10_politica_http_https.svg)

## 5. DHCP Snooping
SW1 opera DHCP Snooping en VLAN 10,20,99. Gi0/0, hacia R1, es trusted; Gi0/1, Gi0/2 y Gi0/3 son untrusted. Binding capturado: 10.15.71.10 en VLAN 10, Gi0/2.

![DHCP Snooping](../evidencias/11_dhcp_snooping.svg)

## 6. Plano de gestión
Solo el host administrador 10.15.71.100 tiene permiso por ACL-ADMIN de acceder a VTY. El router y switch mostraron SSH Enabled - version 2.0. Se desactivaron Telnet y servidores de administración web; tiempo de inactividad VTY 5 minutos; timeout SSH 60 s; 2 reintentos SSH; bloqueo 300 segundos tras 3 intentos fallidos en 60 s; log de errores y buffer.

![SSH administrativo](../evidencias/12_gestion_ssh.svg)

## 7. CIS: metodología y ejecución
El script Python Paramiko conecta por SSH a R1 y SW1 desde Windows 10.15.71.100. Lee show running-config, calcula 13 controles por dispositivo, conserva el ANTES, pide confirmación SI, aplica correcciones sin tocar VLAN, IP o ACL de usuarios, guarda y genera DESPUÉS.

| Dispositivo | Antes | Después automático | Verificación final |
|---|---:|---:|---:|
| R1-1571 | 5/13 | 12/13 | 13/13 |
| SW1-1571 | 3/13 | 13/13 | 13/13 |
| **Total** | **8/26** | **25/26** | **26/26** |

**El script original informó 17 controles corregidos.** Se realizó una corrección adicional de no ip domain lookup en R1 y el verificador final reconoció correctamente la variante con espacios, sin sobrescribir los informes originales. La mejora neta total es de 18 estados conformes.

![Gráfico CIS](../evidencias/13_comparacion_cis.svg)

## 8. Límites de la evidencia
La evaluación es un conjunto de **13 comprobaciones locales inspiradas en CIS por equipo** y no supone haber ejecutado todo el Cisco CIS Benchmark. La documentación incorpora transcripciones de los resultados a partir de capturas. Para satisfacción completa de la rúbrica todavía faltan el video YouTube, las capturas directas adicionales de VLAN/ACL/SSH, la anotación de nombre y matrícula sobre la topología GNS3 y las exportaciones reales sanitizadas show running-config.

## 9. Seguridad de los anexos
No publicar passwords, secrets, hashes ni claves privadas. Los archivos de la carpeta configuraciones/ son resúmenes documentales reconstruidos; antes de entregar, reemplazarlos por salidas reales de cada equipo previamente revisadas. Los scripts piden la contraseña en ejecución, sin codificarla en el archivo.

## 10. Documentación PDF
Se elaboró un **informe técnico PDF de 16 páginas** con las capturas reales, la metodología y la comparación CIS, incluido en el paquete descargable del proyecto. Debe subirse además a la raíz de este repositorio para que pueda accederse desde GitHub.
