import platform
import time
import psutil

def system_snapshot():
    vm = psutil.virtual_memory()
    disk = psutil.disk_usage('/')
    net = psutil.net_io_counters()
    return {'hostname': platform.node(), 'platform': platform.platform(), 'uptime_seconds': int(time.time() - psutil.boot_time()), 'cpu_percent': psutil.cpu_percent(interval=0.2), 'memory_percent': vm.percent, 'memory_available_bytes': vm.available, 'root_disk_percent': disk.percent, 'network_bytes_sent': net.bytes_sent, 'network_bytes_received': net.bytes_recv}
