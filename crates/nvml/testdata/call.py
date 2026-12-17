import ctypes, sys
function, gpu, kind, value = sys.argv[1:5]
nvml = ctypes.CDLL("libnvidia-ml.so.1")
nvml.nvmlErrorString.restype = ctypes.c_char_p
def check(code):
    if code:
        sys.stdout.buffer.write(b"\x01" + nvml.nvmlErrorString(code))
        sys.exit()
check(nvml.nvmlInit_v2())
arguments, filled = [], b""
if gpu != "-":
    device = ctypes.c_void_p()
    check(nvml.nvmlDeviceGetHandleByIndex(int(gpu), ctypes.byref(device)))
    arguments.append(device)
if kind == "value":
    arguments.append(ctypes.c_uint(int(value)))
else:
    filled = ctypes.create_string_buffer(bytes.fromhex(value), len(value) // 2)
    arguments.append(filled)
    if kind == "text":
        arguments.append(ctypes.c_uint(len(filled)))
check(getattr(nvml, function)(*arguments))
sys.stdout.buffer.write(b"\x00" + bytes(filled))
nvml.nvmlShutdown()
