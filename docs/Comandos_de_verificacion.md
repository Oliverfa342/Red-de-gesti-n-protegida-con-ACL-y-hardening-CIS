# Comandos de verificación — Laboratorio V3

Estos comandos son **solo consultas y pruebas**. Ejecutar cada bloque en la consola indicada.

## R1-1571 — Cisco 7200 (GNS3)
```cisco
terminal length 0
show ip interface brief
show ip route connected
show ip dhcp binding
show ip access-lists ACL-USUARIOS
show ip ssh
show login
show running-config | section line vty
show ip access-lists ACL-ADMIN
show ip http server status
show running-config
```

## SW1-1571 — Cisco IOSvL2 (GNS3)
```cisco
terminal length 0
show vlan brief
show interfaces trunk
show ip dhcp snooping
show ip dhcp snooping binding
show ip interface brief
show ip ssh
show login
show running-config | section line vty
show ip access-lists ACL-ADMIN
show ip http server status
show running-config
```

## USER-PC-1 — Alpine Linux
```sh
ip -4 addr show eth0
ip route
ping -c 3 10.15.71.1
ping -c 3 10.15.71.70
curl -m 5 -I http://10.15.71.70
curl -k -m 5 -I https://10.15.71.70
```

## Windows administrador — PowerShell (VMnet2 IP 10.15.71.100)
```powershell
ssh -oKexAlgorithms=+diffie-hellman-group14-sha1 -oHostKeyAlgorithms=+ssh-rsa -oCiphers=+aes128-cbc -oMACs=+hmac-sha1 oliver@10.15.71.97
ssh -oKexAlgorithms=+diffie-hellman-group14-sha1 -oHostKeyAlgorithms=+ssh-rsa -oMACs=+hmac-sha1 oliver@10.15.71.98
Test-NetConnection 10.15.71.97 -Port 23 -InformationLevel Quiet
Test-NetConnection 10.15.71.97 -Port 80 -InformationLevel Quiet
Test-NetConnection 10.15.71.98 -Port 23 -InformationLevel Quiet
Test-NetConnection 10.15.71.98 -Port 80 -InformationLevel Quiet
```

Los parámetros SSH excepcionales se usaron **solo** por compatibilidad con el IOS heredado del laboratorio. No deben generalizarse a redes de producción.

## Verificación CIS — PowerShell
```powershell
py -m pip install "paramiko==4.0.0"
py .\scripts\verificar_cis_v3_1571.py
```

La verificación final es de solo lectura. El script de aplicación original puede sobrescribir informes ANTES si se vuelve a ejecutar, por eso se conserva el resultado original.
