# 🔍 Escáner de Puertos Multihilo v2.0

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.7+-blue.svg" alt="Python Version">
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License">
  <img src="https://img.shields.io/badge/Version-2.0-orange.svg" alt="Version">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg" alt="Platform">
</p>

Una herramienta profesional de escaneo de puertos desarrollada en Python con capacidades avanzadas para análisis de seguridad de redes.

---

## ✨ Características v2.0

| Característica | Descripción |
|----------------|-------------|
| 🚀 **Multithreading** | Escaneo paralelo con hasta 500+ hilos concurrentes |
| 🎯 **Banner Grabbing** | Identificación automática de servicios |
| 🔍 **Detección de OS** | Fingerprinting por TTL y puertos característicos |
| 🌐 **Escaneo TCP/UDP** | Soporte para ambos protocolos |
| 📡 **Redes CIDR** | Escaneo de rangos completos (ej: 192.168.1.0/24) |
| 📊 **Export JSON/CSV** | Múltiples formatos de salida |
| 📈 **Barra de Progreso** | Visualización en tiempo real |
| 🛡️ **Robusto** | Manejo completo de excepciones |

---

## 📋 Tabla de Contenidos

- [Características](#-características-v20)
- [Teoría: TCP Three-Way Handshake](#-teoría-tcp-three-way-handshake)
- [Teoría: Detección de OS](#-teoría-detección-de-os)
- [Instalación](#-instalación)
- [Uso](#-uso)
- [Ejemplos](#-ejemplos)
- [Formatos de Exportación](#-formatos-de-exportación)
- [Consideraciones Legales](#%EF%B8%8F-consideraciones-éticas-y-legales)

---

## 📚 Teoría: TCP Three-Way Handshake

### ¿Qué es el TCP Handshake?

El **TCP Three-Way Handshake** es el proceso fundamental para establecer conexiones TCP:

```
    Cliente                                    Servidor
       │                                          │
       │  ─────────── SYN (seq=x) ──────────────► │
       │          "¿Puedo conectarme?"            │
       │                                          │
       │  ◄─────── SYN-ACK (seq=y, ack=x+1) ───── │
       │       "Sí, y yo también quiero"          │
       │                                          │
       │  ─────────── ACK (ack=y+1) ─────────────►│
       │            "Perfecto, conectado"         │
       │                                          │
       │  ════════ CONEXIÓN ESTABLECIDA ══════════│
```

### Estados de Puerto

| Estado | Respuesta | Significado |
|--------|-----------|-------------|
| **Abierto** | SYN-ACK | Servicio escuchando |
| **Cerrado** | RST | Sin servicio |
| **Filtrado** | Timeout | Firewall bloqueando |

---

## 🔍 Teoría: Detección de OS

### TTL Fingerprinting

El valor **TTL (Time To Live)** varía según el sistema operativo:

| TTL | Sistema Operativo |
|-----|-------------------|
| 64 | Linux/Unix/macOS |
| 128 | Windows |
| 255 | Cisco/Network Device |

### Detección por Puertos

| Puertos Abiertos | Sistema Probable |
|------------------|------------------|
| 135, 139, 445, 3389 | Windows |
| 22, 111 | Linux/Unix |
| 22, 548, 631 | macOS |

---

## 💻 Requisitos

- **Python 3.7** o superior
- Sin dependencias externas (solo librería estándar)

```bash
python --version
```

---

## 📥 Instalación

```bash
git clone https://github.com/Arnold262021/network-security-tools.git
cd network-security-tools
python scanner.py --help
```

---

## 🚀 Uso

### Sintaxis Básica

```bash
python scanner.py -t <OBJETIVO> [opciones]
```

### Argumentos Principales

| Argumento | Descripción | Default |
|-----------|-------------|---------|
| `-t, --target` | IP, hostname o rango CIDR | *Requerido* |
| `-p, --ports` | Rango de puertos | 1-1024 |
| `-T, --threads` | Número de hilos | 100 |
| `--timeout` | Timeout en segundos | 1.0 |
| `-o, --output` | Archivo de salida | - |
| `--format` | Formato (txt, json, csv) | txt |

### Argumentos Avanzados

| Argumento | Descripción |
|-----------|-------------|
| `--protocol {tcp,udp,both}` | Protocolo a escanear |
| `--udp` | Escanear solo UDP |
| `--detect-os` | Detectar sistema operativo |
| `--network` | Modo escaneo de red CIDR |
| `--ping-sweep` | Solo descubrir hosts activos |
| `-v, --verbose` | Modo detallado |
| `--no-progress` | Sin barra de progreso |

---

## 📝 Ejemplos

### Escaneo TCP Básico
```bash
python scanner.py -t 192.168.1.1 -p 1-1000
```

### Escaneo con Detección de OS
```bash
python scanner.py -t 192.168.1.1 --detect-os -v
```

### Escaneo UDP
```bash
python scanner.py -t 192.168.1.1 -p 53,123,161 --udp
```

### Escaneo TCP y UDP
```bash
python scanner.py -t 192.168.1.1 -p 1-500 --protocol both
```

### Exportar a JSON
```bash
python scanner.py -t 192.168.1.1 -p 1-1000 -o scan.json --format json
```

### Exportar a CSV
```bash
python scanner.py -t 192.168.1.1 -p 1-1000 -o scan.csv --format csv
```

### Escaneo de Red CIDR
```bash
python scanner.py -t 192.168.1.0/24 -p 22,80,443 --network
```

### Descubrimiento de Hosts
```bash
python scanner.py -t 192.168.1.0/24 --ping-sweep
```

---

## 📊 Formatos de Exportación

### JSON
```json
{
  "scan_info": {
    "target": "192.168.1.1",
    "protocol": "tcp",
    "detected_os": "Windows"
  },
  "summary": {
    "tcp_open": 3,
    "tcp_closed": 997,
    "tcp_filtered": 0
  },
  "tcp_open_ports": [
    {"port": 80, "service": "HTTP", "banner": "..."}
  ]
}
```

### CSV
```
Puerto,Protocolo,Estado,Servicio,Banner,Razon
80,TCP,open,HTTP,Apache/2.4.41,
443,TCP,open,HTTPS,,
22,TCP,open,SSH,OpenSSH 8.2,
```

---

## 🖥️ Ejemplo de Salida

```
============================================================
  ESCANER DE PUERTOS MULTIHILO v2.0
============================================================
  Objetivo:    192.168.1.1
  Puertos:     1 - 1000
  Protocolo:   TCP
  Hilos:       100

  [*] Detectando sistema operativo...
  [+] OS Detectado: Windows
      |-- TTL: 128

------------------------------------------------------------
  Escaneando 1000 puertos (TCP) con 100 hilos...
------------------------------------------------------------

  Progreso: [████████████████████░░░░░░░░░░] 67% | 670/1000 | ETA: 3s

============================================================
  RESUMEN DEL ESCANEO
============================================================
  Puertos escaneados: 1000
  TCP Abiertos:       5
  TCP Cerrados:       993
  TCP Filtrados:      2
  Sistema Operativo:  Windows
  Duracion:           8.45 segundos
  Velocidad:          118 puertos/seg
============================================================
```

---

## 📁 Estructura del Proyecto

```
network-security-tools/
├── scanner.py          # Escáner principal (v2.0)
├── README.md           # Esta documentación
├── requirements.txt    # Dependencias
├── .gitignore          # Exclusiones Git
└── results.json        # Ejemplo de output
```

---

## ⚖️ Consideraciones Éticas y Legales

> ⚠️ **ADVERTENCIA IMPORTANTE**

### ✅ Uso Permitido
- Sistemas **propios**
- **Laboratorios** de práctica
- Auditorías con **autorización escrita**
- Entornos de **CTF y educación**

### ❌ Uso Prohibido
- Sistemas **sin autorización**
- Actividades de **hacking malicioso**
- Violación de **privacidad**

---

## 📄 Licencia

MIT License - Ver archivo LICENSE

---

## 🛠️ Changelog

### v2.0 (Actual)
- ✅ Detección de Sistema Operativo
- ✅ Escaneo UDP
- ✅ Exportación JSON/CSV
- ✅ Escaneo de redes CIDR
- ✅ Barra de progreso en tiempo real
- ✅ Ping sweep para descubrimiento

### v1.0
- Escaneo TCP multihilo
- Banner grabbing
- Exportación TXT

---

<p align="center">
  Desarrollado con ❤️ para la comunidad de ciberseguridad
</p>
