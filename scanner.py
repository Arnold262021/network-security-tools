#!/usr/bin/env python3
"""
Escáner de Puertos Multihilo Avanzado
=====================================

Herramienta profesional de escaneo de puertos con:
- Escaneo TCP y UDP multihilo
- Banner Grabbing
- Detección de Sistema Operativo (OS Fingerprinting)
- Escaneo de redes CIDR
- Exportación JSON/CSV
- Barra de progreso en tiempo real

Autor: Arnold
Proyecto: Portfolio de Ciberseguridad
Licencia: MIT
Versión: 2.0
"""

import socket
import threading
import argparse
import sys
import json
import csv
import ipaddress
import struct
import time
from queue import Queue
from datetime import datetime
from typing import Optional, Dict, List, Tuple, Set


# ============================================================================
# CONSTANTES Y CONFIGURACIÓN
# ============================================================================

# Diccionario de servicios TCP comunes
TCP_SERVICES: Dict[int, str] = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC",
    139: "NetBIOS-SSN", 143: "IMAP", 443: "HTTPS", 445: "Microsoft-DS",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

# Diccionario de servicios UDP comunes
UDP_SERVICES: Dict[int, str] = {
    53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client", 69: "TFTP",
    123: "NTP", 137: "NetBIOS-NS", 138: "NetBIOS-DGM", 161: "SNMP",
    162: "SNMP-Trap", 500: "IKE", 514: "Syslog", 520: "RIP",
    1194: "OpenVPN", 1900: "SSDP", 4500: "NAT-T",
}

# Fingerprinting de OS por TTL
OS_TTL_SIGNATURES: Dict[int, str] = {
    64: "Linux/Unix/macOS",
    128: "Windows",
    255: "Cisco/Network Device",
    60: "HP-UX",
    200: "Windows (legacy)",
}

# Puertos típicos por sistema operativo
OS_PORT_SIGNATURES: Dict[str, List[int]] = {
    "Windows": [135, 139, 445, 3389],
    "Linux": [22, 111],
    "macOS": [22, 548, 631],
}


# ============================================================================
# CLASE BARRA DE PROGRESO
# ============================================================================

class ProgressBar:
    """Barra de progreso en tiempo real para el escaneo."""
    
    def __init__(self, total: int, width: int = 40):
        """
        Inicializa la barra de progreso.
        
        Args:
            total: Número total de elementos a procesar.
            width: Ancho de la barra en caracteres.
        """
        self.total = total
        self.width = width
        self.current = 0
        self.start_time = time.time()
        self.lock = threading.Lock()
    
    def update(self, amount: int = 1) -> None:
        """Actualiza el progreso."""
        with self.lock:
            self.current += amount
    
    def get_progress_string(self) -> str:
        """Genera la cadena de la barra de progreso."""
        with self.lock:
            if self.total == 0:
                return ""
            
            percentage = (self.current / self.total) * 100
            filled = int(self.width * self.current / self.total)
            bar = '#' * filled + '-' * (self.width - filled)
            
            # Calcular ETA
            elapsed = time.time() - self.start_time
            if self.current > 0:
                eta = (elapsed / self.current) * (self.total - self.current)
                eta_str = f"{eta:.0f}s"
            else:
                eta_str = "N/A"
            
            return f"\r  Progreso: [{bar}] {percentage:5.1f}% | {self.current}/{self.total} | ETA: {eta_str}"
    
    def display(self) -> None:
        """Muestra la barra de progreso."""
        sys.stdout.write(self.get_progress_string())
        sys.stdout.flush()
    
    def finish(self) -> None:
        """Finaliza la barra de progreso."""
        sys.stdout.write("\n")
        sys.stdout.flush()


# ============================================================================
# CLASE PRINCIPAL: PORT SCANNER
# ============================================================================

class PortScanner:
    """
    Escáner de puertos multihilo avanzado.
    
    Soporta escaneo TCP/UDP, detección de OS, y exportación en múltiples formatos.
    """
    
    def __init__(
        self,
        target_ip: str,
        port_range: Tuple[int, int] = (1, 1024),
        timeout: float = 1.0,
        thread_count: int = 100,
        verbose: bool = False,
        protocol: str = "tcp",
        detect_os: bool = False,
        show_progress: bool = True
    ):
        """
        Inicializa el escáner de puertos.
        
        Args:
            target_ip: IP objetivo o hostname a escanear.
            port_range: Rango de puertos como tupla (inicio, fin).
            timeout: Timeout para conexiones en segundos.
            thread_count: Número de hilos concurrentes.
            verbose: Activar modo verbose.
            protocol: Protocolo a usar ('tcp', 'udp', 'both').
            detect_os: Activar detección de sistema operativo.
            show_progress: Mostrar barra de progreso.
        """
        self.original_target = target_ip
        self.target_ip = self._resolve_target(target_ip)
        self.port_range = port_range
        self.timeout = timeout
        self.thread_count = min(thread_count, port_range[1] - port_range[0] + 1)
        self.verbose = verbose
        self.protocol = protocol.lower()
        self.detect_os_flag = detect_os
        self.show_progress = show_progress
        
        # Estructuras thread-safe para resultados
        self.open_ports: List[int] = []
        self.filtered_ports: List[int] = []
        self.closed_ports: int = 0
        self.results: Dict[int, Dict] = {}
        self.filtered_results: Dict[int, Dict] = {}
        self.udp_results: Dict[int, Dict] = {}
        self.lock = threading.Lock()
        
        # Cola de puertos para los workers
        self.port_queue: Queue = Queue()
        
        # Estadísticas
        self.ports_scanned = 0
        self.start_time: Optional[datetime] = None
        self.end_time: Optional[datetime] = None
        
        # Detección de OS
        self.detected_os: Optional[str] = None
        self.detected_ttl: Optional[int] = None
        
        # Barra de progreso
        self.progress_bar: Optional[ProgressBar] = None
    
    def _resolve_target(self, target: str) -> str:
        """Resuelve un hostname a dirección IP."""
        try:
            ip = socket.gethostbyname(target)
            return ip
        except socket.gaierror:
            raise ValueError(f"No se puede resolver el objetivo: {target}")
    
    @staticmethod
    def validate_ip(ip: str) -> bool:
        """Valida si una cadena es una dirección IPv4 válida."""
        try:
            socket.inet_aton(ip)
            return True
        except socket.error:
            return False
    
    def detect_os(self) -> Tuple[Optional[str], Optional[int]]:
        """
        Detecta el sistema operativo del objetivo usando TTL fingerprinting.
        
        Returns:
            tuple: (nombre_os, ttl) o (None, None) si no se puede detectar.
        """
        try:
            # Intentar obtener TTL mediante conexión TCP a un puerto común
            test_ports = [80, 443, 22, 445, 135]
            
            for port in test_ports:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(self.timeout)
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)
                    
                    result = sock.connect_ex((self.target_ip, port))
                    
                    if result == 0:
                        # Conexión exitosa - intentar obtener TTL
                        # En Windows, usar getsockopt para obtener TTL
                        try:
                            ttl = sock.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
                        except:
                            ttl = None
                        
                        sock.close()
                        
                        # Inferir OS por TTL si lo obtuvimos
                        if ttl:
                            for sig_ttl, os_name in OS_TTL_SIGNATURES.items():
                                if abs(ttl - sig_ttl) <= 5:
                                    return (os_name, ttl)
                        
                        # Fallback: inferir por puertos abiertos
                        break
                    sock.close()
                except:
                    continue
            
            # Método alternativo: inferir por puertos conocidos
            return self._infer_os_by_ports()
            
        except Exception as e:
            if self.verbose:
                print(f"  [!] Error en detección de OS: {e}")
            return (None, None)
    
    def _infer_os_by_ports(self) -> Tuple[Optional[str], Optional[int]]:
        """Infiere el OS basándose en puertos típicos abiertos."""
        windows_ports = {135, 139, 445, 3389}
        linux_ports = {22, 111}
        
        open_set = set(self.open_ports)
        
        windows_matches = len(open_set & windows_ports)
        linux_matches = len(open_set & linux_ports)
        
        if windows_matches > linux_matches and windows_matches > 0:
            return ("Windows (inferido por puertos)", 128)
        elif linux_matches > 0:
            return ("Linux/Unix (inferido por puertos)", 64)
        
        return (None, None)
    
    def grab_banner(self, sock: socket.socket, port: int) -> str:
        """Intenta obtener el banner de un servicio."""
        try:
            sock.settimeout(2.0)
            
            if port in [80, 8080, 8000, 8888]:
                sock.send(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            elif port in [21, 25, 110, 143]:
                pass
            else:
                sock.send(b"\r\n")
            
            banner = sock.recv(1024)
            
            try:
                banner_text = banner.decode('utf-8', errors='ignore').strip()
            except:
                banner_text = banner.decode('latin-1', errors='ignore').strip()
            
            if len(banner_text) > 200:
                banner_text = banner_text[:200] + "..."
            
            return banner_text
            
        except:
            return ""
    
    def scan_port_tcp(self, port: int) -> Dict:
        """Escanea un puerto TCP individual."""
        service = TCP_SERVICES.get(port, "unknown")
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            result = sock.connect_ex((self.target_ip, port))
            
            if result == 0:
                banner = self.grab_banner(sock, port)
                sock.close()
                return {
                    'port': port,
                    'protocol': 'tcp',
                    'state': 'open',
                    'service': service,
                    'banner': banner
                }
            else:
                sock.close()
                return {
                    'port': port,
                    'protocol': 'tcp',
                    'state': 'closed',
                    'service': service,
                    'banner': ''
                }
                
        except socket.timeout:
            return {
                'port': port,
                'protocol': 'tcp',
                'state': 'filtered',
                'service': service,
                'banner': '',
                'reason': 'timeout - posible firewall'
            }
            
        except socket.error as e:
            return {
                'port': port,
                'protocol': 'tcp',
                'state': 'closed',
                'service': service,
                'banner': '',
                'reason': str(e)
            }
        except Exception as e:
            return {
                'port': port,
                'protocol': 'tcp',
                'state': 'closed',
                'service': service,
                'banner': '',
                'reason': str(e)
            }
    
    def scan_port_udp(self, port: int) -> Dict:
        """
        Escanea un puerto UDP individual.
        
        UDP es sin conexión, así que:
        - Sin respuesta = posiblemente abierto o filtrado
        - ICMP Port Unreachable = cerrado
        """
        service = UDP_SERVICES.get(port, "unknown")
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            
            # Enviar paquete UDP vacío o específico por servicio
            if port == 53:  # DNS
                # Query DNS simple
                sock.sendto(b'\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00', 
                           (self.target_ip, port))
            elif port == 123:  # NTP
                # NTP version request
                sock.sendto(b'\x1b' + 47 * b'\0', (self.target_ip, port))
            elif port == 161:  # SNMP
                # SNMP get request (community 'public')
                sock.sendto(b'\x30\x26\x02\x01\x01\x04\x06public', (self.target_ip, port))
            else:
                # Paquete genérico
                sock.sendto(b'\x00', (self.target_ip, port))
            
            try:
                data, addr = sock.recvfrom(1024)
                sock.close()
                
                return {
                    'port': port,
                    'protocol': 'udp',
                    'state': 'open',
                    'service': service,
                    'banner': data.decode('utf-8', errors='ignore')[:50] if data else ''
                }
            except socket.timeout:
                sock.close()
                return {
                    'port': port,
                    'protocol': 'udp',
                    'state': 'open|filtered',
                    'service': service,
                    'banner': '',
                    'reason': 'sin respuesta'
                }
                
        except socket.error as e:
            if "unreachable" in str(e).lower():
                return {
                    'port': port,
                    'protocol': 'udp',
                    'state': 'closed',
                    'service': service,
                    'banner': '',
                    'reason': 'ICMP port unreachable'
                }
            return {
                'port': port,
                'protocol': 'udp',
                'state': 'open|filtered',
                'service': service,
                'banner': '',
                'reason': str(e)
            }
        except Exception as e:
            return {
                'port': port,
                'protocol': 'udp',
                'state': 'open|filtered',
                'service': service,
                'banner': '',
                'reason': str(e)
            }
    
    def _get_service_name(self, port: int, protocol: str = "tcp") -> str:
        """Obtiene el nombre del servicio para un puerto."""
        if protocol == "udp":
            return UDP_SERVICES.get(port, "unknown")
        return TCP_SERVICES.get(port, "unknown")
    
    def worker(self) -> None:
        """Worker thread que procesa puertos de la cola."""
        while True:
            try:
                port = self.port_queue.get_nowait()
            except:
                break
            
            # Escanear según protocolo configurado
            if self.protocol in ["tcp", "both"]:
                result = self.scan_port_tcp(port)
                self._process_result(result)
            
            if self.protocol in ["udp", "both"]:
                result = self.scan_port_udp(port)
                self._process_udp_result(result)
            
            # Actualizar barra de progreso
            if self.progress_bar:
                self.progress_bar.update()
                if not self.verbose:
                    self.progress_bar.display()
            
            self.port_queue.task_done()
    
    def _process_result(self, result: Dict) -> None:
        """Procesa resultado de escaneo TCP."""
        with self.lock:
            port = result['port']
            
            if result['state'] == 'open':
                self.open_ports.append(port)
                self.results[port] = result
                if self.verbose:
                    self._print_port_result(result)
                    
            elif result['state'] == 'filtered':
                self.filtered_ports.append(port)
                self.filtered_results[port] = result
                if self.verbose:
                    self._print_filtered_result(result)
                    
            else:
                self.closed_ports += 1
            
            self.ports_scanned += 1
    
    def _process_udp_result(self, result: Dict) -> None:
        """Procesa resultado de escaneo UDP."""
        with self.lock:
            port = result['port']
            
            if result['state'] in ['open', 'open|filtered']:
                self.udp_results[port] = result
                if self.verbose:
                    self._print_udp_result(result)
    
    def _print_port_result(self, result: Dict) -> None:
        """Imprime resultado de puerto TCP abierto."""
        port = result['port']
        service = result['service']
        banner = result['banner']
        
        print(f"\n  [+] Puerto {port:5d}/tcp  ABIERTO    {service}")
        
        if banner:
            banner_lines = banner.split('\n')[:2]
            for line in banner_lines:
                if line.strip():
                    print(f"      |-- Banner: {line.strip()[:60]}")
    
    def _print_filtered_result(self, result: Dict) -> None:
        """Imprime resultado de puerto filtrado."""
        port = result['port']
        service = result['service']
        reason = result.get('reason', 'sin respuesta')
        
        print(f"\n  [?] Puerto {port:5d}/tcp  FILTRADO   {service}")
        print(f"      |-- Razon: {reason}")
    
    def _print_udp_result(self, result: Dict) -> None:
        """Imprime resultado de puerto UDP."""
        port = result['port']
        service = result['service']
        state = result['state']
        
        print(f"\n  [*] Puerto {port:5d}/udp  {state.upper():<12} {service}")
    
    def run_scan(self) -> Dict[int, Dict]:
        """Ejecuta el escaneo completo de puertos."""
        self.start_time = datetime.now()
        
        # Mostrar información del escaneo
        self._print_scan_header()
        
        # Detección de OS si está habilitada
        if self.detect_os_flag:
            print("\n  [*] Detectando sistema operativo...")
            self.detected_os, self.detected_ttl = self.detect_os()
            if self.detected_os:
                print(f"  [+] OS Detectado: {self.detected_os}")
                if self.detected_ttl:
                    print(f"      |-- TTL: {self.detected_ttl}")
            else:
                print("  [!] No se pudo detectar el OS")
        
        # Llenar la cola con todos los puertos
        for port in range(self.port_range[0], self.port_range[1] + 1):
            self.port_queue.put(port)
        
        total_ports = self.port_range[1] - self.port_range[0] + 1
        
        print(f"\n{'-' * 60}")
        protocol_str = self.protocol.upper()
        print(f"  Escaneando {total_ports} puertos ({protocol_str}) con {self.thread_count} hilos...")
        print(f"{'-' * 60}")
        
        # Inicializar barra de progreso
        if self.show_progress:
            multiplier = 2 if self.protocol == "both" else 1
            self.progress_bar = ProgressBar(total_ports * multiplier)
        
        # Crear y arrancar los hilos workers
        threads: List[threading.Thread] = []
        
        for _ in range(self.thread_count):
            thread = threading.Thread(target=self.worker)
            thread.daemon = True
            threads.append(thread)
            thread.start()
        
        # Esperar a que todos los hilos terminen
        for thread in threads:
            thread.join()
        
        # Finalizar barra de progreso
        if self.progress_bar and not self.verbose:
            self.progress_bar.finish()
        
        self.end_time = datetime.now()
        
        # Mostrar resumen
        self._print_scan_summary()
        
        return self.results
    
    def _print_scan_header(self) -> None:
        """Imprime el encabezado del escaneo."""
        print("\n" + "=" * 60)
        print("  ESCANER DE PUERTOS MULTIHILO v2.0")
        print("=" * 60)
        print(f"  Objetivo:    {self.original_target}")
        if self.original_target != self.target_ip:
            print(f"  IP Resuelta: {self.target_ip}")
        print(f"  Puertos:     {self.port_range[0]} - {self.port_range[1]}")
        print(f"  Protocolo:   {self.protocol.upper()}")
        print(f"  Hilos:       {self.thread_count}")
        print(f"  Timeout:     {self.timeout}s")
        print(f"  Inicio:      {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    
    def _print_scan_summary(self) -> None:
        """Imprime el resumen del escaneo."""
        duration = (self.end_time - self.start_time).total_seconds()
        
        print(f"\n{'=' * 60}")
        print("  RESUMEN DEL ESCANEO")
        print(f"{'=' * 60}")
        print(f"  Puertos escaneados: {self.ports_scanned}")
        
        # Resultados TCP
        if self.protocol in ["tcp", "both"]:
            print(f"  TCP Abiertos:       {len(self.open_ports)}")
            print(f"  TCP Cerrados:       {self.closed_ports}")
            print(f"  TCP Filtrados:      {len(self.filtered_ports)}")
        
        # Resultados UDP
        if self.protocol in ["udp", "both"]:
            print(f"  UDP Abiertos/Filt:  {len(self.udp_results)}")
        
        # Detección de OS
        if self.detected_os:
            print(f"  Sistema Operativo:  {self.detected_os}")
        
        print(f"  Duracion:           {duration:.2f} segundos")
        if duration > 0:
            print(f"  Velocidad:          {self.ports_scanned / duration:.0f} puertos/seg")
        print(f"{'=' * 60}\n")
    
    def print_results(self) -> None:
        """Muestra todos los resultados del escaneo."""
        # Resultados TCP
        if self.results:
            print("\n" + "=" * 60)
            print("  PUERTOS TCP ABIERTOS")
            print("=" * 60)
            print(f"  {'PUERTO':<10} {'ESTADO':<10} {'SERVICIO':<15} {'BANNER'}")
            print(f"  {'-' * 56}")
            
            for port in sorted(self.results.keys()):
                info = self.results[port]
                banner = info['banner'][:25] + "..." if len(info['banner']) > 25 else info['banner']
                banner = banner.replace('\n', ' ').replace('\r', '')
                print(f"  {port:<10} {info['state']:<10} {info['service']:<15} {banner}")
            print("=" * 60)
        
        # Puertos filtrados
        if self.filtered_results:
            print("\n" + "=" * 60)
            print("  PUERTOS TCP FILTRADOS")
            print("=" * 60)
            for port in sorted(self.filtered_results.keys()):
                info = self.filtered_results[port]
                print(f"  {port:<10} {info['state']:<10} {info['service']:<15}")
            print("=" * 60)
        
        # Resultados UDP
        if self.udp_results:
            print("\n" + "=" * 60)
            print("  PUERTOS UDP ABIERTOS/FILTRADOS")
            print("=" * 60)
            print(f"  {'PUERTO':<10} {'ESTADO':<15} {'SERVICIO':<15}")
            print(f"  {'-' * 40}")
            
            for port in sorted(self.udp_results.keys()):
                info = self.udp_results[port]
                print(f"  {port:<10} {info['state']:<15} {info['service']:<15}")
            print("=" * 60)
    
    def export_results(self, filename: str, format_type: str = "txt") -> None:
        """
        Exporta los resultados del escaneo.
        
        Args:
            filename: Nombre del archivo de salida.
            format_type: Formato de salida ('txt', 'json', 'csv').
        """
        if format_type == "json":
            self._export_json(filename)
        elif format_type == "csv":
            self._export_csv(filename)
        else:
            self._export_txt(filename)
    
    def _export_json(self, filename: str) -> None:
        """Exporta resultados en formato JSON."""
        try:
            duration = (self.end_time - self.start_time).total_seconds()
            
            data = {
                "scan_info": {
                    "target": self.original_target,
                    "target_ip": self.target_ip,
                    "port_range": f"{self.port_range[0]}-{self.port_range[1]}",
                    "protocol": self.protocol,
                    "start_time": self.start_time.isoformat(),
                    "end_time": self.end_time.isoformat(),
                    "duration_seconds": duration,
                    "detected_os": self.detected_os
                },
                "summary": {
                    "total_scanned": self.ports_scanned,
                    "tcp_open": len(self.open_ports),
                    "tcp_closed": self.closed_ports,
                    "tcp_filtered": len(self.filtered_ports),
                    "udp_open_filtered": len(self.udp_results)
                },
                "tcp_open_ports": [
                    {
                        "port": port,
                        "service": self.results[port]["service"],
                        "state": self.results[port]["state"],
                        "banner": self.results[port]["banner"]
                    }
                    for port in sorted(self.results.keys())
                ],
                "tcp_filtered_ports": [
                    {
                        "port": port,
                        "service": self.filtered_results[port]["service"],
                        "reason": self.filtered_results[port].get("reason", "")
                    }
                    for port in sorted(self.filtered_results.keys())
                ],
                "udp_ports": [
                    {
                        "port": port,
                        "service": self.udp_results[port]["service"],
                        "state": self.udp_results[port]["state"]
                    }
                    for port in sorted(self.udp_results.keys())
                ]
            }
            
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            
            print(f"\n  [OK] Resultados exportados a: {filename} (JSON)\n")
            
        except Exception as e:
            print(f"\n  [X] Error al exportar JSON: {e}\n")
    
    def _export_csv(self, filename: str) -> None:
        """Exporta resultados en formato CSV."""
        try:
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                
                # Encabezados
                writer.writerow(['Puerto', 'Protocolo', 'Estado', 'Servicio', 'Banner', 'Razon'])
                
                # Puertos TCP abiertos
                for port in sorted(self.results.keys()):
                    info = self.results[port]
                    writer.writerow([
                        port, 'TCP', info['state'], info['service'],
                        info['banner'].replace('\n', ' ')[:100], ''
                    ])
                
                # Puertos TCP filtrados
                for port in sorted(self.filtered_results.keys()):
                    info = self.filtered_results[port]
                    writer.writerow([
                        port, 'TCP', info['state'], info['service'],
                        '', info.get('reason', '')
                    ])
                
                # Puertos UDP
                for port in sorted(self.udp_results.keys()):
                    info = self.udp_results[port]
                    writer.writerow([
                        port, 'UDP', info['state'], info['service'],
                        '', info.get('reason', '')
                    ])
            
            print(f"\n  [OK] Resultados exportados a: {filename} (CSV)\n")
            
        except Exception as e:
            print(f"\n  [X] Error al exportar CSV: {e}\n")
    
    def _export_txt(self, filename: str) -> None:
        """Exporta resultados en formato TXT."""
        try:
            duration = (self.end_time - self.start_time).total_seconds()
            
            with open(filename, 'w', encoding='utf-8') as f:
                f.write("=" * 60 + "\n")
                f.write("REPORTE DE ESCANEO DE PUERTOS v2.0\n")
                f.write("=" * 60 + "\n\n")
                
                f.write(f"Objetivo:           {self.original_target}\n")
                if self.original_target != self.target_ip:
                    f.write(f"IP Resuelta:        {self.target_ip}\n")
                f.write(f"Rango de puertos:   {self.port_range[0]} - {self.port_range[1]}\n")
                f.write(f"Protocolo:          {self.protocol.upper()}\n")
                f.write(f"Fecha de escaneo:   {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Duracion:           {duration:.2f}s\n")
                
                if self.detected_os:
                    f.write(f"Sistema Operativo:  {self.detected_os}\n")
                
                f.write(f"\nPuertos TCP abiertos:   {len(self.open_ports)}\n")
                f.write(f"Puertos TCP filtrados:  {len(self.filtered_ports)}\n")
                f.write(f"Puertos UDP abiertos:   {len(self.udp_results)}\n\n")
                
                if self.results:
                    f.write("-" * 60 + "\n")
                    f.write("PUERTOS TCP ABIERTOS:\n")
                    f.write("-" * 60 + "\n\n")
                    
                    for port in sorted(self.results.keys()):
                        info = self.results[port]
                        f.write(f"Puerto: {port}/tcp\n")
                        f.write(f"  Estado:   {info['state']}\n")
                        f.write(f"  Servicio: {info['service']}\n")
                        if info['banner']:
                            f.write(f"  Banner:   {info['banner'][:200]}\n")
                        f.write("\n")
                
                if self.udp_results:
                    f.write("-" * 60 + "\n")
                    f.write("PUERTOS UDP:\n")
                    f.write("-" * 60 + "\n\n")
                    
                    for port in sorted(self.udp_results.keys()):
                        info = self.udp_results[port]
                        f.write(f"Puerto: {port}/udp - {info['state']} - {info['service']}\n")
                
                f.write("\n" + "=" * 60 + "\n")
                f.write("Generado por: Escaner de Puertos Multihilo v2.0\n")
                f.write("=" * 60 + "\n")
            
            print(f"\n  [OK] Resultados exportados a: {filename} (TXT)\n")
            
        except IOError as e:
            print(f"\n  [X] Error al exportar TXT: {e}\n")


# ============================================================================
# ESCANEO DE REDES CIDR
# ============================================================================

def parse_cidr(cidr_string: str) -> List[str]:
    """
    Parsea un rango CIDR y retorna lista de IPs.
    
    Args:
        cidr_string: Rango en formato CIDR (ej: 192.168.1.0/24)
        
    Returns:
        list: Lista de direcciones IP como strings.
    """
    try:
        network = ipaddress.ip_network(cidr_string, strict=False)
        # Excluir dirección de red y broadcast
        hosts = [str(host) for host in network.hosts()]
        return hosts
    except ValueError as e:
        raise ValueError(f"Formato CIDR invalido: {cidr_string}. Ejemplo: 192.168.1.0/24")


def ping_host(ip: str, timeout: float = 1.0) -> bool:
    """
    Verifica si un host está activo intentando conectar a puertos comunes.
    
    Args:
        ip: Dirección IP a verificar.
        timeout: Timeout en segundos.
        
    Returns:
        bool: True si el host responde, False en caso contrario.
    """
    common_ports = [80, 443, 22, 445, 139, 21, 25, 3389]
    
    for port in common_ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            
            if result == 0:
                return True
        except:
            continue
    
    return False


def network_scan(cidr: str, ports: str, threads: int = 50, timeout: float = 1.0, 
                 ping_sweep: bool = False) -> Dict[str, Dict]:
    """
    Escanea una red completa.
    
    Args:
        cidr: Rango de red en formato CIDR.
        ports: Rango de puertos.
        threads: Número de hilos.
        timeout: Timeout de conexión.
        ping_sweep: Solo hacer ping sweep sin escaneo de puertos.
        
    Returns:
        dict: Resultados por host.
    """
    print(f"\n  [*] Parseando red: {cidr}")
    
    try:
        hosts = parse_cidr(cidr)
    except ValueError as e:
        print(f"  [X] Error: {e}")
        return {}
    
    print(f"  [*] Total de hosts a escanear: {len(hosts)}")
    
    # Descubrimiento de hosts activos
    print(f"\n  [*] Descubriendo hosts activos...")
    active_hosts = []
    
    for i, ip in enumerate(hosts):
        if ping_host(ip, timeout):
            active_hosts.append(ip)
            print(f"  [+] Host activo: {ip}")
        
        # Mostrar progreso cada 10 hosts
        if (i + 1) % 10 == 0:
            print(f"  ... verificados {i + 1}/{len(hosts)} hosts")
    
    print(f"\n  [*] Hosts activos encontrados: {len(active_hosts)}")
    
    if ping_sweep:
        return {"active_hosts": active_hosts}
    
    # Escanear puertos en hosts activos
    results = {}
    
    for ip in active_hosts:
        print(f"\n  [*] Escaneando {ip}...")
        try:
            port_range = parse_port_range(ports)
            scanner = PortScanner(
                target_ip=ip,
                port_range=port_range,
                timeout=timeout,
                thread_count=threads,
                verbose=False,
                show_progress=False
            )
            scanner.run_scan()
            results[ip] = {
                "open_ports": scanner.open_ports,
                "results": scanner.results
            }
        except Exception as e:
            print(f"  [!] Error escaneando {ip}: {e}")
    
    return results


# ============================================================================
# FUNCIONES CLI
# ============================================================================

def print_banner() -> None:
    """Muestra el banner ASCII de la herramienta."""
    banner = """
    +===========================================================+
    |                                                           |
    |   ####   ####  ####  #####                                |
    |   #   # #    # #   #   #                                  |
    |   ####  #    # ####    #                                  |
    |   #     #    # #   #   #                                  |
    |   #      ####  #   #   #                                  |
    |                                                           |
    |   ##### ####   ###  #   # #   # ##### ####                |
    |   #     #     #   # ##  # ##  # #     #   #               |
    |   ##### #     ##### # # # # # # ####  ####                |
    |       # #     #   # #  ## #  ## #     #  #                |
    |   ##### ####  #   # #   # #   # ##### #   #               |
    |                                                           |
    |          Escaner de Puertos Multihilo v2.0                |
    |          Portfolio de Ciberseguridad                      |
    |          TCP/UDP | OS Detection | CIDR Scan               |
    +===========================================================+
    """
    print(banner)


def parse_arguments() -> argparse.Namespace:
    """Parsea los argumentos de línea de comandos."""
    parser = argparse.ArgumentParser(
        description="Escaner de Puertos Multihilo Avanzado v2.0",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos de uso:
  # Escaneo TCP basico
  python scanner.py -t 192.168.1.1 -p 1-1000

  # Escaneo con deteccion de OS
  python scanner.py -t 192.168.1.1 --detect-os

  # Escaneo UDP
  python scanner.py -t 192.168.1.1 -p 53,123,161 --udp

  # Escaneo TCP y UDP
  python scanner.py -t 192.168.1.1 -p 1-100 --protocol both

  # Exportar a JSON
  python scanner.py -t 192.168.1.1 -o results.json --format json

  # Exportar a CSV
  python scanner.py -t 192.168.1.1 -o results.csv --format csv

  # Escaneo de red CIDR
  python scanner.py -t 192.168.1.0/24 -p 22,80,443 --network

  # Solo descubrimiento de hosts
  python scanner.py -t 192.168.1.0/24 --ping-sweep

ADVERTENCIA: Use esta herramienta solo en sistemas propios o con autorizacion.
        """
    )
    
    parser.add_argument(
        '-t', '--target',
        type=str,
        required=True,
        help='IP objetivo, hostname o rango CIDR (ej: 192.168.1.0/24)'
    )
    
    parser.add_argument(
        '-p', '--ports',
        type=str,
        default='1-1024',
        help='Rango de puertos (ej: 1-1024, 80,443,8080). Default: 1-1024'
    )
    
    parser.add_argument(
        '-T', '--threads',
        type=int,
        default=100,
        help='Numero de hilos concurrentes. Default: 100'
    )
    
    parser.add_argument(
        '--timeout',
        type=float,
        default=1.0,
        help='Timeout de conexion en segundos. Default: 1.0'
    )
    
    parser.add_argument(
        '-o', '--output',
        type=str,
        help='Archivo de salida para exportar resultados'
    )
    
    parser.add_argument(
        '--format',
        type=str,
        choices=['txt', 'json', 'csv'],
        default='txt',
        help='Formato de salida (txt, json, csv). Default: txt'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Modo verbose - muestra informacion detallada'
    )
    
    parser.add_argument(
        '--no-banner',
        action='store_true',
        help='No mostrar el banner ASCII al inicio'
    )
    
    parser.add_argument(
        '--protocol',
        type=str,
        choices=['tcp', 'udp', 'both'],
        default='tcp',
        help='Protocolo a escanear (tcp, udp, both). Default: tcp'
    )
    
    parser.add_argument(
        '--udp',
        action='store_true',
        help='Escanear solo puertos UDP (equivalente a --protocol udp)'
    )
    
    parser.add_argument(
        '--detect-os',
        action='store_true',
        help='Intentar detectar el sistema operativo del objetivo'
    )
    
    parser.add_argument(
        '--network',
        action='store_true',
        help='Tratar el objetivo como rango de red CIDR'
    )
    
    parser.add_argument(
        '--ping-sweep',
        action='store_true',
        help='Solo descubrir hosts activos (sin escaneo de puertos)'
    )
    
    parser.add_argument(
        '--no-progress',
        action='store_true',
        help='No mostrar barra de progreso'
    )
    
    return parser.parse_args()


def parse_port_range(port_string: str) -> Tuple[int, int]:
    """
    Parsea una cadena de rango de puertos.
    
    Soporta formatos:
    - Rango: "1-1024"
    - Lista: "22,80,443" (retorna min y max)
    - Individual: "80"
    """
    try:
        if ',' in port_string:
            # Lista de puertos
            ports = [int(p.strip()) for p in port_string.split(',')]
            start = min(ports)
            end = max(ports)
        elif '-' in port_string:
            parts = port_string.split('-')
            start = int(parts[0])
            end = int(parts[1])
        else:
            start = end = int(port_string)
        
        if start < 1 or end > 65535:
            raise ValueError("Los puertos deben estar entre 1 y 65535")
        if start > end:
            raise ValueError("El puerto inicial debe ser menor o igual al final")
        
        return (start, end)
        
    except (ValueError, IndexError):
        raise ValueError(f"Formato de puertos invalido: {port_string}")


def main() -> None:
    """Punto de entrada principal del escáner."""
    try:
        args = parse_arguments()
        
        if not args.no_banner:
            print_banner()
        
        # Determinar protocolo
        protocol = args.protocol
        if args.udp:
            protocol = "udp"
        
        # Escaneo de red CIDR
        if args.network or args.ping_sweep or '/' in args.target:
            results = network_scan(
                cidr=args.target,
                ports=args.ports,
                threads=args.threads,
                timeout=args.timeout,
                ping_sweep=args.ping_sweep
            )
            
            if args.output and not args.ping_sweep:
                # Exportar resultados de red
                with open(args.output, 'w') as f:
                    json.dump(results, f, indent=2)
                print(f"\n  [OK] Resultados de red exportados a: {args.output}")
            
            return
        
        # Escaneo individual
        try:
            port_range = parse_port_range(args.ports)
        except ValueError as e:
            print(f"\n  [X] Error: {e}\n")
            sys.exit(1)
        
        try:
            scanner = PortScanner(
                target_ip=args.target,
                port_range=port_range,
                timeout=args.timeout,
                thread_count=args.threads,
                verbose=args.verbose,
                protocol=protocol,
                detect_os=args.detect_os,
                show_progress=not args.no_progress
            )
        except ValueError as e:
            print(f"\n  [X] Error: {e}\n")
            sys.exit(1)
        
        scanner.run_scan()
        
        if args.verbose:
            scanner.print_results()
        
        if args.output:
            scanner.export_results(args.output, args.format)
        
    except KeyboardInterrupt:
        print("\n\n  [!] Escaneo cancelado por el usuario.\n")
        sys.exit(0)
    except Exception as e:
        print(f"\n  [X] Error inesperado: {e}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
