package main

import (
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

var macRe = regexp.MustCompile(`(?i)\b([0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`)

// parseARPTable: doc /proc/net/arp (Linux) va tra MAC cho ip.
func parseARPTable(text, ip string) string {
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == ip {
			m := strings.ToUpper(fields[3])
			if m != "" && m != "00:00:00:00:00:00" && macRe.MatchString(m) {
				return m
			}
		}
	}
	return ""
}

func macFromARP(host string) string {
	if runtime.GOOS == "windows" {
		out, err := exec.Command("arp", "-a", host).Output()
		if err != nil {
			return ""
		}
		m := macRe.FindString(string(out))
		if m == "" {
			return ""
		}
		m = strings.ToUpper(strings.ReplaceAll(m, "-", ":"))
		if m == "00:00:00:00:00:00" {
			return ""
		}
		return m
	}
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return ""
	}
	return parseARPTable(string(b), host)
}

// vendor OUI (prefix 3 byte, uppercase co dau ':')
var ouiVendors = map[string]string{
	// Apple
	"00:1B:63": "Apple", "00:1E:C2": "Apple", "00:23:DF": "Apple", "00:25:00": "Apple",
	"00:25:BC": "Apple", "00:26:B0": "Apple", "00:26:BB": "Apple", "28:6A:BA": "Apple",
	"28:CF:E9": "Apple", "3C:07:54": "Apple", "40:6C:8F": "Apple", "60:03:08": "Apple",
	"60:FB:42": "Apple", "7C:6D:62": "Apple", "8C:58:77": "Apple", "9C:04:EB": "Apple",
	"A4:5E:60": "Apple", "A8:5B:78": "Apple", "AC:29:3A": "Apple", "B8:78:2E": "Apple",
	"BC:52:B7": "Apple", "D8:30:62": "Apple", "DC:2B:2A": "Apple", "F0:18:98": "Apple",
	"F4:5C:89": "Apple", "04:0C:CE": "Apple", "10:DD:B1": "Apple", "18:65:90": "Apple",
	"20:78:F0": "Apple", "2C:F0:A2": "Apple", "34:12:98": "Apple", "44:D8:84": "Apple",
	"5C:59:48": "Apple", "70:CD:60": "Apple", "84:B1:53": "Apple", "90:72:40": "Apple",
	"A0:99:9B": "Apple", "B0:34:95": "Apple", "C8:2A:14": "Apple", "D0:03:4B": "Apple",
	"E4:8B:7F": "Apple", "F8:1E:DF": "Apple",
	// Espressif / IoT
	"24:0A:C4": "Espressif IoT", "24:6F:28": "Espressif IoT", "30:AE:A4": "Espressif IoT",
	"3C:61:05": "Espressif IoT", "3C:71:BF": "Espressif IoT", "40:F5:20": "Espressif IoT",
	"48:3F:DA": "Espressif IoT", "4C:11:AE": "Espressif IoT", "58:BF:25": "Espressif IoT",
	"5C:CF:7F": "Espressif IoT", "60:01:94": "Espressif IoT", "68:C6:3A": "Espressif IoT",
	"70:03:9F": "Espressif IoT", "80:7D:3A": "Espressif IoT", "84:0D:8E": "Espressif IoT",
	"84:F3:EB": "Espressif IoT", "8C:AA:B5": "Espressif IoT", "90:97:D5": "Espressif IoT",
	"94:B9:7E": "Espressif IoT", "A0:20:A6": "Espressif IoT", "A4:CF:12": "Espressif IoT",
	"AC:67:B2": "Espressif IoT", "B4:E6:2D": "Espressif IoT", "B8:F0:09": "Espressif IoT",
	"BC:DD:C2": "Espressif IoT", "C4:4F:33": "Espressif IoT", "C8:2B:96": "Espressif IoT",
	"CC:50:E3": "Espressif IoT", "D8:A0:1D": "Espressif IoT", "DC:4F:22": "Espressif IoT",
	"E0:98:06": "Espressif IoT", "EC:FA:BC": "Espressif IoT", "F4:CF:A2": "Espressif IoT",
	"FC:F5:C4": "Espressif IoT",
	// Raspberry Pi
	"B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi", "28:CD:C1": "Raspberry Pi",
	// Hikvision / EZVIZ
	"44:19:B6": "Hikvision/EZVIZ", "BC:AD:28": "Hikvision/EZVIZ", "C0:56:E3": "Hikvision/EZVIZ",
	"28:57:BE": "Hikvision/EZVIZ", "4C:BD:8F": "Hikvision/EZVIZ", "54:C4:15": "Hikvision/EZVIZ",
	// Dahua
	"3C:EF:8C": "Dahua", "38:AF:29": "Dahua", "90:02:A9": "Dahua", "E0:50:8B": "Dahua", "A0:BD:1D": "Dahua",
	// ZTE
	"00:15:EB": "ZTE", "00:1F:A4": "ZTE", "34:DE:1A": "ZTE", "4C:09:B4": "ZTE",
	"8C:E1:17": "ZTE", "98:2C:BE": "ZTE",
	// TP-Link
	"50:C7:BF": "TP-Link", "14:CC:20": "TP-Link", "B0:4E:26": "TP-Link", "EC:08:6B": "TP-Link",
	"98:DA:C4": "TP-Link", "60:32:B1": "TP-Link", "A4:2B:B0": "TP-Link", "C0:25:E9": "TP-Link",
	"F4:EC:38": "TP-Link", "90:F6:52": "TP-Link",
	// Xiaomi
	"64:09:80": "Xiaomi", "78:11:DC": "Xiaomi", "F8:A4:5F": "Xiaomi", "28:6C:07": "Xiaomi",
	"50:8F:4C": "Xiaomi", "8C:BE:BE": "Xiaomi", "9C:99:A0": "Xiaomi", "0C:1D:AF": "Xiaomi",
	"74:23:44": "Xiaomi", "34:CE:00": "Xiaomi",
	// Huawei
	"00:E0:FC": "Huawei", "28:6E:D4": "Huawei", "48:46:FB": "Huawei", "70:72:3C": "Huawei",
	"80:FB:06": "Huawei", "84:A8:E4": "Huawei", "B4:15:13": "Huawei", "D0:7A:B5": "Huawei",
	"E0:24:7F": "Huawei",
	// Intel / Realtek (PC/laptop)
	"00:1B:21": "Intel", "00:1E:64": "Intel", "00:21:6A": "Intel", "00:22:FA": "Intel",
	"00:24:D7": "Intel", "3C:A9:F4": "Intel", "7C:7A:91": "Intel", "A0:36:9F": "Intel",
	"B4:96:91": "Intel", "E4:B3:18": "Intel", "F8:16:54": "Intel", "00:E0:4C": "Realtek",
	// Router / network gear
	"00:1B:FC": "ASUS", "00:1F:C6": "ASUS", "04:D4:C4": "ASUS", "1C:87:2C": "ASUS",
	"2C:FD:A1": "ASUS", "50:46:5D": "ASUS", "AC:22:0B": "ASUS", "D8:50:E6": "ASUS",
	"00:14:6C": "Netgear", "00:1B:2F": "Netgear", "00:1F:33": "Netgear", "20:4E:7F": "Netgear",
	"A0:04:60": "Netgear", "C0:3F:0E": "Netgear", "E0:91:F5": "Netgear",
	"00:15:6D": "Ubiquiti", "04:18:D6": "Ubiquiti", "24:A4:3C": "Ubiquiti", "44:D9:E7": "Ubiquiti",
	"68:D7:9A": "Ubiquiti", "74:83:C2": "Ubiquiti", "78:8A:20": "Ubiquiti", "DC:9F:DB": "Ubiquiti",
	"E0:63:DA": "Ubiquiti", "F0:9F:C2": "Ubiquiti", "FC:EC:DA": "Ubiquiti",
	// Virtual
	"00:05:69": "VMware", "00:0C:29": "VMware", "00:1C:14": "VMware", "00:50:56": "VMware",
}

func vendorFromMAC(mac string) string {
	mac = strings.ToUpper(strings.TrimSpace(mac))
	if len(mac) < 8 {
		return ""
	}
	return ouiVendors[mac[:8]]
}
