#!/usr/bin/env python3
"""
Escáner de Puertos Multihilo con Banner Grabbing
=================================================

Herramienta profesional de escaneo de puertos que utiliza multithreading
para realizar escaneos eficientes con capacidad de identificación de servicios.

Autor: Arnold
Proyecto: Portfolio de Ciberseguridad
Licencia: MIT
"""

import socket
import threading
import argparse
import sys
from queue import Queue
from datetime import datetime
from typing import Optional, Dict, List, Tuple


# Diccionario de servicios comunes
COMMON_SERVICES: Dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCBind",
    135: "MSRPC",
    139: "NetBIOS-SSN",
    143: "IMAP",
    443: "HTTPS",
    445: "Microsoft-DS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


class PortScanner:
    """
    Escáner de puertos multihilo con capacidad de banner grabbing.
    
    Esta clase implementa un escáner de puertos TCP utilizando múltiples
    hilos para mejorar la velocidad del escaneo. Incluye funcionalidad
    de banner grabbing para identificar servicios en puertos abiertos.
    
    Attributes:
        target_ip (str): Dirección IP objetivo del escaneo.
        port_range (tuple): Tupla (inicio, fin) del rango de puertos.
        timeout (float): Tiempo máximo de espera por conexión en segundos.
        thread_count (int): Número de hilos concurrentes para el escaneo.
        open_ports (list): Lista de puertos abiertos encontrados.
        results (dict): Diccionario con resultados detallados del escaneo.
        lock (threading.Lock): Lock para operaciones thread-safe.
        verbose (bool): Modo verbose para salida detallada.
    """
    
    def __init__(
        self,
        target_ip: str,
        port_range: Tuple[int, int] = (1, 1024),
        timeout: float = 1.0,
        thread_count: int = 100,
        verbose: bool = False
    ):
        """
        Inicializa el escáner de puertos.
        
        Args:
            target_ip: IP objetivo o hostname a escanear.
            port_range: Rango de puertos como tupla (inicio, fin).
            timeout: Timeout para conexiones en segundos.
            thread_count: Número de hilos concurrentes.
            verbose: Activar modo verbose.
        
        Raises:
            ValueError: Si la IP es inválida o no se puede resolver.
        """
        self.original_target = target_ip
        self.target_ip = self._resolve_target(target_ip)
        self.port_range = port_range
        self.timeout = timeout
        self.thread_count = min(thread_count, port_range[1] - port_range[0] + 1)
        self.verbose = verbose
        
        # Estructuras thread-safe para resultados
        self.open_ports: List[int] = []
        self.filtered_ports: List[int] = []
        self.closed_ports: int = 0
        self.results: Dict[int, Dict] = {}
        self.filtered_results: Dict[int, Dict] = {}
        self.lock = threading.Lock()
        
        # Cola de puertos para los workers
        self.port_queue: Queue = Queue()
        
        # Estadísticas
        self.ports_scanned = 0
        self.start_time: Optional[datetime] = None
        self.end_time: Optional[datetime] = None
    
    def _resolve_target(self, target: str) -> str:
        """
        Resuelve un hostname a dirección IP o valida una IP existente.
        
        Args:
            target: Hostname o dirección IP.
            
        Returns:
            str: Dirección IP resuelta.
            
        Raises:
            ValueError: Si no se puede resolver el objetivo.
        """
        try:
            # Intentar resolver como hostname
            ip = socket.gethostbyname(target)
            return ip
        except socket.gaierror:
            raise ValueError(f"No se puede resolver el objetivo: {target}")
    
    @staticmethod
    def validate_ip(ip: str) -> bool:
        """
        Valida si una cadena es una dirección IPv4 válida.
        
        Args:
            ip: Cadena a validar.
            
        Returns:
            bool: True si es una IP válida, False en caso contrario.
        """
        try:
            socket.inet_aton(ip)
            return True
        except socket.error:
            return False
    
    def grab_banner(self, sock: socket.socket, port: int) -> str:
        """
        Intenta obtener el banner de un servicio en un socket conectado.
        
        Algunos servicios envían un banner al conectarse. Esta función
        intenta leer los primeros 1024 bytes para identificar el servicio.
        
        Args:
            sock: Socket conectado al puerto.
            port: Número de puerto (para enviar solicitudes específicas).
            
        Returns:
            str: Banner del servicio o cadena vacía si no hay banner.
        """
        try:
            # Configurar timeout corto para banner grabbing
            sock.settimeout(2.0)
            
            # Para HTTP, enviar solicitud GET
            if port in [80, 8080, 8000, 8888]:
                sock.send(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            # Para otros servicios que podrían necesitar estímulo
            elif port in [21, 25, 110, 143]:
                pass  # Estos servicios suelen enviar banner automáticamente
            else:
                # Enviar algo genérico para servicios que esperan input
                sock.send(b"\r\n")
            
            # Intentar recibir banner
            banner = sock.recv(1024)
            
            # Decodificar y limpiar el banner
            try:
                banner_text = banner.decode('utf-8', errors='ignore').strip()
            except:
                banner_text = banner.decode('latin-1', errors='ignore').strip()
            
            # Limitar longitud del banner para display
            if len(banner_text) > 200:
                banner_text = banner_text[:200] + "..."
            
            return banner_text
            
        except socket.timeout:
            return ""
        except socket.error:
            return ""
        except Exception:
            return ""
    
    def scan_port(self, port: int) -> Dict:
        """
        Escanea un puerto individual en el objetivo.
        
        Realiza un intento de conexión TCP al puerto especificado.
        Si la conexión es exitosa, intenta obtener el banner del servicio.
        
        Args:
            port: Número de puerto a escanear.
            
        Returns:
            dict: Información del puerto con estado (open, closed, filtered).
        """
        service = self._get_service_name(port)
        
        try:
            # Crear socket TCP
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            # Intentar conexión (TCP Three-Way Handshake)
            result = sock.connect_ex((self.target_ip, port))
            
            if result == 0:
                # Puerto abierto - intentar banner grabbing
                banner = self.grab_banner(sock, port)
                
                port_info = {
                    'port': port,
                    'state': 'open',
                    'service': service,
                    'banner': banner
                }
                
                sock.close()
                return port_info
            else:
                sock.close()
                # Puerto cerrado (conexión rechazada)
                return {
                    'port': port,
                    'state': 'closed',
                    'service': service,
                    'banner': ''
                }
                
        except socket.timeout:
            # Puerto filtrado (sin respuesta - posible firewall)
            return {
                'port': port,
                'state': 'filtered',
                'service': service,
                'banner': '',
                'reason': 'timeout - posible firewall'
            }
            
        except socket.error as e:
            # Error de conexión - considerar como cerrado
            return {
                'port': port,
                'state': 'closed',
                'service': service,
                'banner': '',
                'reason': str(e)
            }
            
        except Exception as e:
            return {
                'port': port,
                'state': 'closed',
                'service': service,
                'banner': '',
                'reason': str(e)
            }
    
    def _get_service_name(self, port: int) -> str:
        """
        Obtiene el nombre del servicio común para un puerto.
        
        Args:
            port: Número de puerto.
            
        Returns:
            str: Nombre del servicio o 'unknown'.
        """
        return COMMON_SERVICES.get(port, "unknown")
    
    def worker(self) -> None:
        """
        Worker thread que procesa puertos de la cola.
        
        Este método es ejecutado por cada hilo worker. Toma puertos
        de la cola compartida y los escanea hasta que la cola está vacía.
        """
        while True:
            try:
                # Obtener puerto de la cola (no bloqueante)
                port = self.port_queue.get_nowait()
            except:
                # Cola vacía, terminar worker
                break
            
            # Escanear el puerto
            result = self.scan_port(port)
            
            with self.lock:
                if result['state'] == 'open':
                    # Puerto abierto
                    self.open_ports.append(port)
                    self.results[port] = result
                    self._print_port_result(result)
                    
                elif result['state'] == 'filtered':
                    # Puerto filtrado (timeout/firewall)
                    self.filtered_ports.append(port)
                    self.filtered_results[port] = result
                    self._print_filtered_result(result)
                    
                else:
                    # Puerto cerrado - solo contar
                    self.closed_ports += 1
                
                # Actualizar contador
                self.ports_scanned += 1
            
            # Marcar tarea como completada
            self.port_queue.task_done()
    
    def _print_port_result(self, result: Dict) -> None:
        """
        Imprime el resultado de un puerto abierto encontrado.
        
        Args:
            result: Diccionario con información del puerto.
        """
        port = result['port']
        service = result['service']
        banner = result['banner']
        
        print(f"  [+] Puerto {port:5d}/tcp  ABIERTO    {service}")
        
        if banner and self.verbose:
            # Mostrar banner en líneas separadas si es largo
            banner_lines = banner.split('\n')[:3]  # Máximo 3 líneas
            for line in banner_lines:
                if line.strip():
                    print(f"      |-- Banner: {line.strip()[:80]}")
    
    def _print_filtered_result(self, result: Dict) -> None:
        """
        Imprime el resultado de un puerto filtrado encontrado.
        
        Args:
            result: Diccionario con información del puerto.
        """
        port = result['port']
        service = result['service']
        reason = result.get('reason', 'sin respuesta')
        
        print(f"  [?] Puerto {port:5d}/tcp  FILTRADO   {service}")
        
        if self.verbose:
            print(f"      |-- Razon: {reason}")
    
    def run_scan(self) -> Dict[int, Dict]:
        """
        Ejecuta el escaneo completo de puertos.
        
        Crea los hilos workers, llena la cola de puertos y espera
        a que todos los puertos sean escaneados.
        
        Returns:
            dict: Diccionario con todos los resultados del escaneo.
        """
        self.start_time = datetime.now()
        
        # Mostrar información del escaneo
        self._print_scan_header()
        
        # Llenar la cola con todos los puertos
        for port in range(self.port_range[0], self.port_range[1] + 1):
            self.port_queue.put(port)
        
        total_ports = self.port_range[1] - self.port_range[0] + 1
        
        print(f"\n{'-' * 60}")
        print(f"  Escaneando {total_ports} puertos con {self.thread_count} hilos...")
        print(f"{'-' * 60}\n")
        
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
        
        self.end_time = datetime.now()
        
        # Mostrar resumen
        self._print_scan_summary()
        
        return self.results
    
    def _print_scan_header(self) -> None:
        """Imprime el encabezado del escaneo."""
        print("\n" + "=" * 60)
        print("  ESCANER DE PUERTOS MULTIHILO")
        print("=" * 60)
        print(f"  Objetivo:    {self.original_target}")
        if self.original_target != self.target_ip:
            print(f"  IP Resuelta: {self.target_ip}")
        print(f"  Puertos:     {self.port_range[0]} - {self.port_range[1]}")
        print(f"  Hilos:       {self.thread_count}")
        print(f"  Timeout:     {self.timeout}s")
        print(f"  Inicio:      {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    
    def _print_scan_summary(self) -> None:
        """Imprime el resumen del escaneo con estadísticas completas."""
        duration = (self.end_time - self.start_time).total_seconds()
        
        print(f"\n{'=' * 60}")
        print("  RESUMEN DEL ESCANEO")
        print(f"{'=' * 60}")
        print(f"  Puertos escaneados: {self.ports_scanned}")
        print(f"  Puertos abiertos:   {len(self.open_ports)}")
        print(f"  Puertos cerrados:   {self.closed_ports}")
        print(f"  Puertos filtrados:  {len(self.filtered_ports)}")
        print(f"  Duracion:           {duration:.2f} segundos")
        if duration > 0:
            print(f"  Velocidad:          {self.ports_scanned / duration:.0f} puertos/seg")
        print(f"{'=' * 60}\n")


    def print_results(self) -> None:
        """
        Muestra todos los resultados del escaneo de forma formateada.
        """
        if not self.results:
            print("\n  [!] No se encontraron puertos abiertos.\n")
            return
        
        print("\n" + "=" * 60)
        print("  PUERTOS ABIERTOS DETECTADOS")
        print("=" * 60)
        print(f"  {'PUERTO':<10} {'ESTADO':<10} {'SERVICIO':<15} {'BANNER'}")
        print(f"  {'-' * 56}")
        
        for port in sorted(self.results.keys()):
            info = self.results[port]
            banner_preview = info['banner'][:30] + "..." if len(info['banner']) > 30 else info['banner']
            banner_preview = banner_preview.replace('\n', ' ').replace('\r', '')
            
            print(f"  {port:<10} {info['state']:<10} {info['service']:<15} {banner_preview}")
        
        print("=" * 60 + "\n")
    
    def export_results(self, filename: str) -> None:
        """
        Exporta los resultados del escaneo a un archivo.
        
        Args:
            filename: Nombre del archivo de salida.
        """
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                f.write("=" * 60 + "\n")
                f.write("REPORTE DE ESCANEO DE PUERTOS\n")
                f.write("=" * 60 + "\n\n")
                
                f.write(f"Objetivo:           {self.original_target}\n")
                if self.original_target != self.target_ip:
                    f.write(f"IP Resuelta:        {self.target_ip}\n")
                f.write(f"Rango de puertos:   {self.port_range[0]} - {self.port_range[1]}\n")
                f.write(f"Fecha de escaneo:   {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Duración:           {(self.end_time - self.start_time).total_seconds():.2f}s\n")
                f.write(f"Puertos abiertos:   {len(self.open_ports)}\n\n")
                
                f.write("-" * 60 + "\n")
                f.write("PUERTOS ABIERTOS:\n")
                f.write("-" * 60 + "\n\n")
                
                if self.results:
                    for port in sorted(self.results.keys()):
                        info = self.results[port]
                        f.write(f"Puerto: {port}/tcp\n")
                        f.write(f"  Estado:   {info['state']}\n")
                        f.write(f"  Servicio: {info['service']}\n")
                        if info['banner']:
                            f.write(f"  Banner:   {info['banner'][:200]}\n")
                        f.write("\n")
                else:
                    f.write("No se encontraron puertos abiertos.\n")
                
                f.write("=" * 60 + "\n")
                f.write("Generado por: Escáner de Puertos Multihilo\n")
                f.write("=" * 60 + "\n")
            
            print(f"\n  [OK] Resultados exportados a: {filename}\n")
            
        except IOError as e:
            print(f"\n  [X] Error al exportar resultados: {e}\n")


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
    |          Escaner de Puertos Multihilo v1.0                |
    |          Portfolio de Ciberseguridad                      |
    +===========================================================+
    """
    print(banner)


def parse_arguments() -> argparse.Namespace:
    """
    Parsea los argumentos de línea de comandos.
    
    Returns:
        argparse.Namespace: Argumentos parseados.
    """
    parser = argparse.ArgumentParser(
        description="Escaner de Puertos Multihilo con Banner Grabbing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos de uso:
  python scanner.py -t 192.168.1.1
  python scanner.py -t ejemplo.com -p 1-1000
  python scanner.py -t 10.0.0.1 -p 80-443 -T 50 -v
  python scanner.py -t localhost -p 1-65535 -o resultados.txt

ADVERTENCIA: Use esta herramienta solo en sistemas propios o con autorizacion.
        """
    )
    
    parser.add_argument(
        '-t', '--target',
        type=str,
        required=True,
        help='IP objetivo o hostname a escanear'
    )
    
    parser.add_argument(
        '-p', '--ports',
        type=str,
        default='1-1024',
        help='Rango de puertos (ejemplo: 1-1024, 80-443). Default: 1-1024'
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
        '-v', '--verbose',
        action='store_true',
        help='Modo verbose - muestra informacion detallada'
    )
    
    parser.add_argument(
        '--no-banner',
        action='store_true',
        help='No mostrar el banner ASCII al inicio'
    )
    
    return parser.parse_args()


def parse_port_range(port_string: str) -> Tuple[int, int]:
    """
    Parsea una cadena de rango de puertos.
    
    Args:
        port_string: Cadena en formato 'inicio-fin' o 'puerto'.
        
    Returns:
        tuple: (puerto_inicio, puerto_fin)
        
    Raises:
        ValueError: Si el formato es inválido.
    """
    try:
        if '-' in port_string:
            parts = port_string.split('-')
            start = int(parts[0])
            end = int(parts[1])
        else:
            start = end = int(port_string)
        
        # Validar rango de puertos
        if start < 1 or end > 65535:
            raise ValueError("Los puertos deben estar entre 1 y 65535")
        if start > end:
            raise ValueError("El puerto inicial debe ser menor o igual al final")
        
        return (start, end)
        
    except (ValueError, IndexError) as e:
        raise ValueError(f"Formato de puertos inválido: {port_string}. Use: inicio-fin (ej: 1-1024)")


def main() -> None:
    """
    Punto de entrada principal del escáner.
    """
    try:
        # Parsear argumentos
        args = parse_arguments()
        
        # Mostrar banner
        if not args.no_banner:
            print_banner()
        
        # Parsear rango de puertos
        try:
            port_range = parse_port_range(args.ports)
        except ValueError as e:
            print(f"\n  [X] Error: {e}\n")
            sys.exit(1)
        
        # Crear escáner
        try:
            scanner = PortScanner(
                target_ip=args.target,
                port_range=port_range,
                timeout=args.timeout,
                thread_count=args.threads,
                verbose=args.verbose
            )
        except ValueError as e:
            print(f"\n  [X] Error: {e}\n")
            sys.exit(1)
        
        # Ejecutar escaneo
        scanner.run_scan()
        
        # Mostrar resultados detallados
        if args.verbose:
            scanner.print_results()
        
        # Exportar si se especificó archivo
        if args.output:
            scanner.export_results(args.output)
        
    except KeyboardInterrupt:
        print("\n\n  [!] Escaneo cancelado por el usuario.\n")
        sys.exit(0)
    except Exception as e:
        print(f"\n  [X] Error inesperado: {e}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
