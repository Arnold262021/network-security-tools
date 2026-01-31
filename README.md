# 🔍 Escáner de Puertos Multihilo

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.7+-blue.svg" alt="Python Version">
  <img src="https://img.shields.io/badge/License-MIT-green.svg" alt="License">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg" alt="Platform">
</p>

Una herramienta profesional de escaneo de puertos TCP desarrollada en Python que utiliza **multithreading** para realizar escaneos eficientes, con capacidad de **Banner Grabbing** para identificación de servicios.

---

## 📋 Tabla de Contenidos

- [Características](#-características)
- [Teoría: TCP Three-Way Handshake](#-teoría-tcp-three-way-handshake)
- [Requisitos](#-requisitos)
- [Instalación](#-instalación)
- [Uso](#-uso)
- [Ejemplos](#-ejemplos)
- [Estructura del Proyecto](#-estructura-del-proyecto)
- [Consideraciones Éticas y Legales](#%EF%B8%8F-consideraciones-éticas-y-legales)
- [Licencia](#-licencia)

---

## ✨ Características

| Característica | Descripción |
|----------------|-------------|
| 🚀 **Multithreading** | Escaneo paralelo con hasta 100+ hilos concurrentes |
| 🎯 **Banner Grabbing** | Identificación automática de servicios (HTTP, SSH, FTP, etc.) |
| ⚡ **Alta Velocidad** | Capacidad de escanear miles de puertos por segundo |
| 🛡️ **Manejo Robusto de Errores** | Gestión de timeouts, errores de red y excepciones |
| 📊 **Exportación de Resultados** | Guarda los resultados en archivos de texto |
| 🖥️ **CLI Intuitiva** | Interfaz de línea de comandos fácil de usar |
| 🔧 **Sin Dependencias Externas** | Solo utiliza librerías estándar de Python |

---

## 📚 Teoría: TCP Three-Way Handshake

### ¿Qué es el TCP Handshake?

El **TCP Three-Way Handshake** (Saludo de Tres Vías) es el proceso fundamental mediante el cual se establece una conexión TCP entre un cliente y un servidor. Este proceso garantiza que ambas partes estén listas para comunicarse y sincroniza los números de secuencia para el intercambio de datos.

### Diagrama del Proceso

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
       │                                          │
```

### Pasos Detallados

#### 1️⃣ SYN (Synchronize)
- El **cliente** envía un paquete con el flag `SYN` activado
- Incluye un número de secuencia inicial aleatorio (`seq=x`)
- El cliente entra en estado `SYN_SENT`

#### 2️⃣ SYN-ACK (Synchronize-Acknowledge)
- El **servidor** recibe el SYN y responde con `SYN-ACK`
- Envía su propio número de secuencia (`seq=y`)
- Confirma el número del cliente (`ack=x+1`)
- El servidor entra en estado `SYN_RECEIVED`

#### 3️⃣ ACK (Acknowledge)
- El **cliente** responde con un `ACK`
- Confirma el número del servidor (`ack=y+1`)
- Ambos entran en estado `ESTABLISHED`

### Aplicación en el Escaneo de Puertos

```python
# Cuando ejecutamos connect_ex(), internamente ocurre:
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
result = sock.connect_ex((target_ip, port))

# Si result == 0:
#   - El handshake se completó exitosamente
#   - El puerto está ABIERTO y hay un servicio escuchando

# Si result != 0:
#   - El handshake falló (RST, timeout, etc.)
#   - El puerto está CERRADO o FILTRADO
```

### Estados de Puerto

| Estado | Descripción | Respuesta del Servidor |
|--------|-------------|------------------------|
| **Abierto** | Servicio escuchando | Completa el handshake (SYN-ACK) |
| **Cerrado** | Sin servicio | Envía RST (Reset) |
| **Filtrado** | Firewall bloqueando | Sin respuesta (timeout) |

---

## 💻 Requisitos

- **Python 3.7** o superior
- Sistema operativo: Windows, Linux o macOS
- Acceso a red para escanear objetivos

### Verificar versión de Python

```bash
python --version
# o
python3 --version
```

---

## 📥 Instalación

### 1. Clonar el repositorio

```bash
git clone https://github.com/TU_USUARIO/network-security-tools.git
cd network-security-tools
```

### 2. Verificar la instalación

```bash
python scanner.py --help
```

> **Nota:** Este proyecto no requiere instalación de dependencias externas. Todas las librerías utilizadas son parte de la biblioteca estándar de Python.

---

## 🚀 Uso

### Sintaxis Básica

```bash
python scanner.py -t <OBJETIVO> [opciones]
```

### Argumentos

| Argumento | Descripción | Default |
|-----------|-------------|---------|
| `-t, --target` | IP objetivo o hostname a escanear | *Requerido* |
| `-p, --ports` | Rango de puertos (ej: 1-1024) | 1-1024 |
| `-T, --threads` | Número de hilos concurrentes | 100 |
| `--timeout` | Timeout de conexión en segundos | 1.0 |
| `-o, --output` | Archivo para exportar resultados | - |
| `-v, --verbose` | Modo verbose (más detalles) | False |
| `--no-banner` | No mostrar banner ASCII | False |

### Mostrar Ayuda

```bash
python scanner.py -h
```

---

## 📝 Ejemplos

### Escaneo Básico
Escanear los primeros 1024 puertos de un host:

```bash
python scanner.py -t 192.168.1.1
```

### Escaneo de Rango Específico
Escanear puertos web comunes:

```bash
python scanner.py -t ejemplo.com -p 80-443
```

### Escaneo Completo con Verbose
Escanear todos los puertos con información detallada:

```bash
python scanner.py -t 10.0.0.1 -p 1-65535 -T 200 -v
```

### Escaneo con Exportación
Guardar resultados en un archivo:

```bash
python scanner.py -t localhost -p 1-1000 -o resultados.txt
```

### Escaneo Rápido con Más Hilos
Aumentar la velocidad con más hilos:

```bash
python scanner.py -t 192.168.1.100 -T 500 --timeout 0.5
```

### Ejemplo de Salida

```
╔═══════════════════════════════════════════════════════════╗
║   ██████╗  ██████╗ ██████╗ ████████╗                      ║
║   ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝                      ║
║   ██████╔╝██║   ██║██████╔╝   ██║                         ║
║   ...                                                     ║
╚═══════════════════════════════════════════════════════════╝

════════════════════════════════════════════════════════════
  ESCÁNER DE PUERTOS MULTIHILO
════════════════════════════════════════════════════════════
  Objetivo:    192.168.1.1
  Puertos:     1 - 1024
  Hilos:       100
  Timeout:     1.0s
  Inicio:      2024-01-15 14:30:22

────────────────────────────────────────────────────────────
  Escaneando 1024 puertos con 100 hilos...
────────────────────────────────────────────────────────────

  [+] Puerto    22/tcp  ABIERTO  SSH
  [+] Puerto    80/tcp  ABIERTO  HTTP
  [+] Puerto   443/tcp  ABIERTO  HTTPS

════════════════════════════════════════════════════════════
  RESUMEN DEL ESCANEO
════════════════════════════════════════════════════════════
  Puertos escaneados: 1024
  Puertos abiertos:   3
  Duración:           2.45 segundos
  Velocidad:          418 puertos/seg
════════════════════════════════════════════════════════════
```

---

## 📁 Estructura del Proyecto

```
network-security-tools/
├── scanner.py          # Script principal del escáner
├── requirements.txt    # Documentación de dependencias
├── README.md           # Esta documentación
├── .gitignore          # Archivos ignorados por Git
└── LICENSE             # Licencia MIT
```

---

## ⚖️ Consideraciones Éticas y Legales

> ⚠️ **ADVERTENCIA IMPORTANTE**

### Uso Responsable

Esta herramienta está diseñada **exclusivamente para fines educativos y pruebas autorizadas**. El escaneo de puertos sin autorización puede ser:

- **Ilegal** en muchas jurisdicciones
- Considerado un **ataque de reconocimiento**
- Violación de **términos de servicio** de ISPs

### ✅ Uso Permitido

- Escanear **sistemas propios**
- Pruebas en **laboratorios de práctica**
- Auditorías con **autorización escrita**
- Entornos de **CTF y educación**

### ❌ Uso Prohibido

- Escanear sistemas **sin autorización**
- Actividades de **hacking malicioso**
- Reconocimiento para **ataques**
- Violación de **privacidad**

### Marco Legal

Antes de usar esta herramienta, familiarízate con las leyes locales, incluyendo:

- **EEUU**: Computer Fraud and Abuse Act (CFAA)
- **EU**: Directiva sobre ataques contra sistemas de información
- **España**: Código Penal Art. 197 bis y siguientes
- **México**: Ley Federal de Protección de Datos Personales

---

## 🛠️ Desarrollo y Contribución

### Clonar para Desarrollo

```bash
git clone https://github.com/TU_USUARIO/network-security-tools.git
cd network-security-tools
```

### Ejecutar Pruebas Locales

```bash
# Verificar sintaxis
python -m py_compile scanner.py

# Escanear localhost
python scanner.py -t 127.0.0.1 -p 1-100 -v
```

### Contribuir

1. Fork el repositorio
2. Crea una rama para tu feature (`git checkout -b feature/nueva-funcionalidad`)
3. Commit tus cambios (`git commit -m 'Add: nueva funcionalidad'`)
4. Push a la rama (`git push origin feature/nueva-funcionalidad`)
5. Abre un Pull Request

---

## 📄 Licencia

Este proyecto está bajo la Licencia MIT. Ver el archivo [LICENSE](LICENSE) para más detalles.

```
MIT License

Copyright (c) 2024 Arnold

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 📞 Contacto

- **Autor**: Arnold
- **Proyecto**: Portfolio de Ciberseguridad
- **GitHub**: [network-security-tools](https://github.com/TU_USUARIO/network-security-tools)

---

<p align="center">
  Desarrollado con ❤️ para la comunidad de ciberseguridad
</p>
