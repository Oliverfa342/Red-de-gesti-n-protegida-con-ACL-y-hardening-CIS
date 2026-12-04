# Red de gestión protegida con ACL y hardening CIS

## Video demostrativo

**[Ver demostración del Laboratorio V3 en YouTube](https://youtu.be/3vNGxVOcD8Y)**

**Oliver Eliam Aquino Paulino** · **Matrícula: 2024-1571**  
**Asignatura:** Seguridad de Redes · ITLA  
**Fecha:** 4 de diciembre de 2026  
**Herramientas:** GNS3 · Cisco 7200 IOS 15.2 · IOSvL2 · Alpine Linux · NGINX · Windows 11 · Python

## 1. Descripción del proyecto

Se implementó una red segmentada en GNS3 para proteger el acceso a los equipos Cisco y controlar la comunicación entre usuarios y servidores. El laboratorio integra direccionamiento basado en matrícula, VLAN, DHCP, enrutamiento inter-VLAN, ACL HTTP/HTTPS, DHCP Snooping y hardening de los dispositivos R1 y SW1.

### Topología real en GNS3

![Topología GNS3 del laboratorio](evidencias/01_topologia_gns3_anotada.webp)

| Enlace | Función |
|---|---|
| R1 Fa0/0 ↔ SW1 Gi0/0 | Trunk 802.1Q |
| SW1 Gi0/1 ↔ WEB-SRV-1 | VLAN 20 |
| SW1 Gi0/2 ↔ USER-PC-1 | VLAN 10 |
| SW1 Gi0/3 ↔ Cloud1 / VMnet2 | VLAN 99, PC administrador Windows |

## 2. Direccionamiento IP

| Equipo | Interfaz | Dirección IP | Función |
|---|---|---|---|
| R1-1571 | Fa0/0.10 | 10.15.71.1/26 | Gateway de usuarios y DHCP |
| R1-1571 | Fa0/0.20 | 10.15.71.65/27 | Gateway del servidor |
| R1-1571 | Fa0/0.99 | 10.15.71.97/27 | Gateway de administración |
| SW1-1571 | Vlan99 | 10.15.71.98/27 | Dirección de gestión |
| USER-PC-1 | eth0 | 10.15.71.10/26 | Cliente DHCP |
| WEB-SRV-1 | eth0 | 10.15.71.70/27 | Servidor HTTP/HTTPS |
| Windows 11 | VMnet2 | 10.15.71.100/27 | PC administrador |

Las pruebas ICMP desde USER-PC-1 confirmaron comunicación con el gateway 10.15.71.1 y con el servidor web 10.15.71.70 sin pérdida de paquetes.

## 3. VLAN, DHCP y enrutamiento

| VLAN | Nombre | Uso |
|---|---|---|
| 10 | USUARIOS | Red de clientes |
| 20 | SERVIDORES | Servidor web |
| 99 | GESTION | Administración de red |
| 998 | AISLAMIENTO | Puertos no utilizados |
| 999 | NATIVA | VLAN nativa del trunk |

El switch utiliza trunk 802.1Q en Gi0/0, con VLAN nativa 999 y VLAN permitidas 10, 20, 99 y 999. Los puertos activos de acceso fueron trasladados fuera de la VLAN 1. R1 implementa enrutamiento router-on-a-stick y proporciona DHCP para la VLAN 10.

### DHCP Snooping

![Asignación DHCP del usuario registrada en el switch](evidencias/02_dhcp_snooping_binding.png)

DHCP Snooping está habilitado en las VLAN 10, 20 y 99. El único puerto confiable es Gi0/0, conectado al router. La tabla registra la IP 10.15.71.10 en VLAN 10 por Gi0/2.

## 4. ACL de la LAN

La lista **ACL-USUARIOS** aplicada de entrada en Fa0/0.10 prohíbe HTTP (TCP 80) desde usuarios al servidor 10.15.71.70, permite HTTPS (TCP 443) y conserva el tráfico IP restante.

| Prueba desde USER-PC-1 | Resultado |
|---|---|
| HTTP a 10.15.71.70 | Bloqueado |
| HTTPS a 10.15.71.70 | HTTP/1.1 200 OK |

Los contadores de R1 mostraron una coincidencia en la regla HTTP denegada y 12 coincidencias en la regla HTTPS permitida.

## 5. Seguridad del plano de gestión

Se habilitó SSH versión 2 en ambos dispositivos y se restringió el acceso por líneas VTY al administrador 10.15.71.100 de la VLAN 99. Se deshabilitaron Telnet y los servidores HTTP/HTTPS administrativos de Cisco.

| Control | Medida aplicada |
|---|---|
| Acceso remoto | SSHv2 únicamente |
| ACL de gestión | Administración desde 10.15.71.100 |
| Inactividad de líneas VTY | 5 minutos |
| Bloqueo por intentos fallidos | 300 s, tras 3 intentos en 60 s |
| Registro de eventos | Marcas de tiempo, buffer y fallos de inicio |
| Seguridad SSH | Timeout 60 s y 2 reintentos |

Los accesos administrativos por SSH se comprobaron desde PowerShell de Windows hacia R1 (10.15.71.97) y SW1 (10.15.71.98).

## 6. Script CIS: auditoría y aplicación

Se ejecutó un programa Python con Paramiko para comprobar 13 controles de hardening por equipo, generar un informe inicial, aplicar las recomendaciones pendientes y emitir un informe posterior.

### Estado inicial

![Informe CIS ANTES](evidencias/03_cis_antes.png)

### Aplicación del hardening

![Ejecución del script de auditoría y corrección](evidencias/04_cis_ejecucion.png)

El script registró **17 controles corregidos automáticamente** entre los dos dispositivos.

### Informe posterior al script

![Informe CIS DESPUÉS](evidencias/05_cis_despues.png)

### Verificación final

![Comprobación final desde PowerShell](evidencias/06_cis_verificacion_consola.png)

![Informe CIS final con 26 controles conformes](evidencias/07_cis_final_26de26.png)

| Equipo | Antes | Después del script | Verificación final |
|---|---:|---:|---:|
| R1-1571 | 5/13 | 12/13 | **13/13** |
| SW1-1571 | 3/13 | 13/13 | **13/13** |
| **Total** | **8/26** | **25/26** | **26/26** |

Después de la aplicación automática se corrigió un último control de búsqueda DNS de R1. La comprobación final confirma **13 de 13** controles en cada equipo.

Los 13 controles por equipo corresponden al conjunto de verificaciones de hardening implementado para el laboratorio.

## 7. Documentación y archivos

**Configuraciones de red**

- [R1-1571](configuraciones/R1-1571.cfg)
- [SW1-1571](configuraciones/SW1-1571.cfg)

**Scripts**

- [Auditoría y aplicación CIS](scripts/cis_v3_1571_compatible.py)
- [Verificación final CIS](scripts/verificar_cis_v3_1571.py)
- [Requisitos Python](scripts/requirements.txt)

**Documentación y resultados**

- [Documentación completa en PDF — Laboratorio V3](Documentacion_Red_Gestion_ACL_Hardening_CIS_Oliver_Eliam_Aquino_Paulino.pdf)
- [Informe técnico](docs/Informe_tecnico_Laboratorio_V3.md)
- [Comandos de verificación](docs/Comandos_de_verificacion.md)
- [Resumen CIS](informes/Resumen_CIS.md)
- [Archivo de entrega](OliverEliamAquinoPaulino_20241571_PF.txt)

## 8. Conclusión

La implementación validó la segmentación VLAN, el enrutamiento entre usuarios y servidores, la entrega de DHCP desde R1, el bloqueo HTTP y acceso HTTPS mediante ACL, el control DHCP Snooping y la protección del plano de gestión mediante SSHv2. La auditoría de hardening pasó de **8/26** controles conformes a **26/26** en la verificación final.
