# Informe técnico: red de gestión protegida con ACL y hardening CIS

**Estudiante:** Oliver Eliam Aquino Paulino  
**Matrícula:** 2024-1571  
**Asignatura:** Seguridad de Redes · ITLA  
**Fecha:** 4 de diciembre de 2026

## 1. Propósito y alcance

El Laboratorio V3 tiene como objetivo proteger el plano de gestión de una infraestructura Cisco mediante VLAN dedicadas, controles de tráfico IP, acceso administrativo SSH y auditoría automatizada de configuraciones de seguridad.

## 2. Infraestructura

La topología fue implementada en GNS3 con un router R1 Cisco 7200, un switch SW1 Cisco IOSvL2, un equipo usuario Alpine Linux, un servidor web Alpine Linux/NGINX y un equipo Windows 11 conectado a la red de gestión por VMware VMnet2.

![Topología del laboratorio](../evidencias/01_topologia_gns3_anotada.webp)

| Elemento | Dirección | Función |
|---|---|---|
| R1, Fa0/0.10 | 10.15.71.1/26 | Router y DHCP de usuarios |
| R1, Fa0/0.20 | 10.15.71.65/27 | Router de servidores |
| R1, Fa0/0.99 | 10.15.71.97/27 | Router de gestión |
| SW1, Vlan99 | 10.15.71.98/27 | Gestión del switch |
| USER-PC-1 | 10.15.71.10/26 | Cliente de VLAN 10 |
| WEB-SRV-1 | 10.15.71.70/27 | Servidor HTTP y HTTPS |
| Windows VMnet2 | 10.15.71.100/27 | Administrador autorizado |

## 3. VLAN, trunk y DHCP

Se configuraron las VLAN 10 (USUARIOS), 20 (SERVIDORES), 99 (GESTION), 998 (AISLAMIENTO) y 999 (NATIVA). Gi0/0 funciona como enlace troncal 802.1Q con VLAN nativa 999. El enrutamiento inter-VLAN se realiza en el router por medio de subinterfaces Fa0/0.10, Fa0/0.20 y Fa0/0.99.

R1 proporciona DHCP a la VLAN 10 mediante el pool USUARIOS. DHCP Snooping está activo para las VLAN 10, 20 y 99. SW1 confía exclusivamente en el enlace Gi0/0 conectado al router.

![Asignación DHCP registrada en SW1](../evidencias/02_dhcp_snooping_binding.png)

## 4. ACL y acceso al servidor web

La ACL extendida ACL-USUARIOS se aplica de entrada a la subinterfaz Fa0/0.10. Su primera regla deniega el tráfico TCP al puerto 80 del servidor 10.15.71.70. La segunda permite TCP al puerto 443, seguido de una regla que acepta el tráfico IP restante.

Durante la prueba desde USER-PC-1, HTTP devolvió error de conexión y HTTPS respondió 200 OK. Los contadores de la ACL registraron una coincidencia de denegación HTTP y doce de permiso HTTPS.

## 5. Seguridad administrativa

Los dispositivos de red utilizan SSHv2 para la administración. Las líneas VTY permiten únicamente SSH y están restringidas mediante una ACL al equipo Windows con dirección 10.15.71.100. Se configuró expiración de sesiones VTY de cinco minutos, registros de fallos, bloqueo de inicio de sesión tras tres intentos fallidos en sesenta segundos, buffer de registros y límites de autenticación SSH.

Las conexiones SSH desde Windows al router y al switch se verificaron correctamente. Telnet y los servicios HTTP/HTTPS de gestión Cisco quedaron deshabilitados.

## 6. Automatización de hardening

El script Python conecta por SSH a R1 y SW1 mediante Paramiko, consulta la configuración activa, evalúa trece controles locales de seguridad en cada equipo, aplica correcciones y genera los informes de antes y después.

### Auditoría inicial

![Informe inicial CIS](../evidencias/03_cis_antes.png)

### Ejecución de las correcciones

![Ejecución del script](../evidencias/04_cis_ejecucion.png)

### Auditoría después de las correcciones

![Informe posterior CIS](../evidencias/05_cis_despues.png)

### Validación final

![Resultado final CIS](../evidencias/07_cis_final_26de26.png)

| Equipo | Antes | Después automático | Verificación final |
|---|---:|---:|---:|
| R1 | 5/13 | 12/13 | 13/13 |
| SW1 | 3/13 | 13/13 | 13/13 |
| **Total** | **8/26** | **25/26** | **26/26** |

El programa informó diecisiete correcciones automáticas. Una corrección adicional en R1 completó la verificación final, con 13 de 13 controles conformes en los dos dispositivos.

## 7. Resultados y conclusiones

El laboratorio validó conectividad y enrutamiento entre VLAN, segmentación de usuarios y gestión, restricciones de acceso HTTP/HTTPS mediante ACL, control de respuestas DHCP autorizadas, y administración por SSHv2 protegida con controles de acceso e inactividad. La auditoría de hardening finalizó con 26 controles conformes de los 26 evaluados.

## 8. Referencias

- [CIS Benchmarks: Cisco](https://www.cisecurity.org/benchmark/cisco)
- [Cisco IOS: Configuration Guides](https://www.cisco.com/)
