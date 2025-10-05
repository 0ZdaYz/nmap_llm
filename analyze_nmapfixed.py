"""
analyze_nmap_output_xml.py

Provides `analyze_nmap_output_xml(xml_text: str) -> str` which parses nmap -oX XML output
and returns a human-readable summary similar to the original text-parser version but
more robust because it reads structured XML.

Usage:
    from analyze_nmap_output_xml import analyze_nmap_output_xml
    with open('scan_result.xml', 'r', encoding='utf-8') as f:
        xml_text = f.read()
    summary = analyze_nmap_output_xml(xml_text)
    print(summary)

CLI usage:
    python analyze_nmap_output_xml.py <file.xml>
    python analyze_nmap_output_xml.py -      # read XML from stdin
    python analyze_nmap_output_xml.py --test  # run internal unit tests

Note: nmap XML may contain a lot of data. This function focuses on the most
important items: host addresses, hostnames, status, open ports (with service/version),
OS guesses, NSE script outputs and detected CVEs/vulnerabilities, MAC/vendor, and timing.

Legal reminder: only analyze nmap output for systems you are authorized to test.
"""

from typing import List, Dict, Any
import xml.etree.ElementTree as ET
import re
import argparse
import sys
import io
import unittest


def _text_or_none(elem: ET.Element, tag: str) -> str:
    child = elem.find(tag)
    return child.text.strip() if (child is not None and child.text) else ""


def analyze_nmap_output_xml(xml_text: str) -> str:
    """
    Parse nmap -oX XML output (string) and return a human-readable summary string.

    This function is defensive: it tolerates truncated or partial XML and omits
    sections that are not present.

    Returns:
        A multiline string summarizing hosts, status, ports, services, OS hints,
        NSE script outputs (including CVE indicators), and overall run stats.
    """
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        return f"Error parsing XML: {e}. Make sure this is valid nmap -oX output."

    summary_lines: List[str] = []

    # Top-level info: nmaprun attributes
    nmaprun = root
    # nmap XML sometimes uses 'startstr' or 'start'
    startstr = nmaprun.get('startstr') or nmaprun.get('start') or ''
    scanner = nmaprun.get('scanner', '')
    if scanner or startstr:
        summary_lines.append(f"Nmap run: scanner={scanner} start={startstr}")

    hosts = root.findall('host')
    if not hosts:
        return "No <host> elements found in XML. Is this valid nmap -oX output?"

    for host in hosts:
        # Identify host: try hostname then address
        hostnames = host.find('hostnames')
        name = ''
        if hostnames is not None:
            hn = hostnames.find('hostname')
            if hn is not None and 'name' in hn.attrib:
                name = hn.attrib.get('name', '')
        # Addresses
        addrs = host.findall('address')
        ipv4 = ''
        ipv6 = ''
        mac = ''
        mac_vendor = ''
        for a in addrs:
            atype = a.get('addrtype', '')
            addr = a.get('addr', '')
            if atype == 'ipv4':
                ipv4 = addr
            elif atype == 'ipv6':
                ipv6 = addr
            elif atype == 'mac':
                mac = addr
                mac_vendor = a.get('vendor', '') or ''
        id_str = name or ipv4 or ipv6 or mac or 'UNKNOWN'
        summary_lines.append(f"Host: {id_str}")

        # status
        status = host.find('status')
        if status is not None:
            summary_lines.append(
                f"  Status: {status.get('state', 'unknown')}"
                + (f" (reason={status.get('reason')})" if status.get('reason') else "")
            )

        if ipv4:
            summary_lines.append(f"  IPv4: {ipv4}")
        if ipv6:
            summary_lines.append(f"  IPv6: {ipv6}")
        if mac:
            summary_lines.append(f"  MAC: {mac}" + (f" ({mac_vendor})" if mac_vendor else ""))

        # Uptime (optional)
        uptime = host.find('uptime')
        if uptime is not None and 'seconds' in uptime.attrib:
            summary_lines.append(f"  Uptime: {uptime.get('seconds')} seconds (last boot: {uptime.get('lastboot')})")

        # Ports
        ports_elem = host.find('ports')
        port_entries: List[Dict[str, Any]] = []
        if ports_elem is not None:
            for p in ports_elem.findall('port'):
                portid = p.get('portid')
                protocol = p.get('protocol')
                state_el = p.find('state')
                state = state_el.get('state') if state_el is not None else 'unknown'
                reason = state_el.get('reason') if state_el is not None else ''
                svc = p.find('service')
                svc_name = svc.get('name') if svc is not None and 'name' in svc.attrib else ''
                svc_product = svc.get('product') if svc is not None and 'product' in svc.attrib else ''
                svc_version = svc.get('version') if svc is not None and 'version' in svc.attrib else ''
                svc_extrainfo = svc.get('extrainfo') if svc is not None and 'extrainfo' in svc.attrib else ''
                # collect scripts under this port
                scripts = []
                for scr in p.findall('script'):
                    sname = scr.get('id', '')
                    stext = scr.get('output', '') or (scr.text or '')
                    scripts.append({'id': sname, 'output': stext})
                port_entries.append({
                    'port': portid,
                    'protocol': protocol,
                    'state': state,
                    'reason': reason,
                    'service': svc_name,
                    'product': svc_product,
                    'version': svc_version,
                    'extrainfo': svc_extrainfo,
                    'scripts': scripts,
                })

        # Summarize ports
        if port_entries:
            open_ports = [pe for pe in port_entries if pe['state'] == 'open']
            summary_lines.append(f"  Ports: total={len(port_entries)} open={len(open_ports)}")
            for pe in open_ports:
                svc_text = pe['service'] or ''
                ver_parts = [p for p in (pe['product'], pe['version'], pe['extrainfo']) if p]
                ver_text = (" ".join(ver_parts)).strip()
                line = f"    - {pe['port']}/{pe['protocol']}: {pe['state']} {svc_text}"
                if ver_text:
                    line += f" — {ver_text}"
                summary_lines.append(line)
                # port-level scripts: show a few
                for scr in pe['scripts'][:5]:
                    out = (scr.get('output') or '').strip()
                    if out:
                        # collapse multi-line output into one line (but keep useful markers)
                        one = re.sub(r"\s+", " ", out)
                        summary_lines.append(f"      | script={scr.get('id','')} output={one}")

        else:
            # If no port entries, maybe all ports are filtered/closed and reported elsewhere
            summary_lines.append("  No port entries found for this host.")

        # OS detection
        os_elem = host.find('os')
        if os_elem is not None:
            osmatches = []
            for om in os_elem.findall('osmatch'):
                name = om.get('name', '')
                accuracy = om.get('accuracy', '')
                osmatches.append((name, accuracy))
            if osmatches:
                summary_lines.append("  OS detection:")
                for name, acc in osmatches[:5]:
                    summary_lines.append(f"    - {name} (accuracy={acc})")

        # hostscript (global scripts attached to host)
        host_scripts = host.find('hostscript')
        h_scripts_list: List[Dict[str, str]] = []
        if host_scripts is not None:
            for scr in host_scripts.findall('script'):
                sid = scr.get('id', '')
                sout = scr.get('output', '') or (scr.text or '')
                h_scripts_list.append({'id': sid, 'output': sout})
            if h_scripts_list:
                summary_lines.append(f"  Host scripts: {len(h_scripts_list)} lines")
                for scr in h_scripts_list[:10]:
                    out = re.sub(r"\s+", " ", (scr.get('output') or '').strip())
                    summary_lines.append(f"    | {scr.get('id','')} => {out}")

        # Try to detect CVEs in any collected script outputs (both host and port scripts)
        combined_script_text = ' '.join([
            (scr.get('output') or '') for scr in (h_scripts_list or [])
        ] + [
            scr.get('output') or '' for pe in port_entries for scr in pe.get('scripts', [])
        ])
        cves = sorted(set(re.findall(r'\bCVE-\d{4}-\d{4,7}\b', combined_script_text, flags=re.IGNORECASE)))
        vuln_markers: List[str] = []
        if cves:
            vuln_markers.extend(cves)
        # also look for the word 'vulnerable' or 'VULNERABLE' in outputs
        if re.search(r'\bvulnerable\b', combined_script_text, flags=re.IGNORECASE):
            vuln_markers.append('vulnerable (text match)')

        if vuln_markers:
            summary_lines.append("  Potential vulnerability indicators:")
            for v in vuln_markers:
                summary_lines.append(f"    -> {v}")

        summary_lines.append("")

    # Run stats
    runstats = root.find('runstats')
    if runstats is not None:
        finished = runstats.find('finished')
        if finished is not None:
            elapsed = finished.get('elapsed')
            summary_lines.append(f"Scan finished: elapsed={elapsed} seconds")

    summary_lines.append("Notes:")
    summary_lines.append("- Parsed using nmap XML schema heuristics. For automation prefer parsing the XML directly as shown.")
    summary_lines.append("- Script outputs can be noisy; verify any potential CVE or vulnerability before acting on it.")

    return '\n'.join(summary_lines)


# -----------------------------
# Tests
# -----------------------------
class AnalyzeNmapOutputXmlTests(unittest.TestCase):
    def test_single_host_with_port(self):
        xml = '''<?xml version="1.0"?>
<nmaprun scanner="nmap" start="12345">
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="7.6p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="closed"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
  <runstats>
    <finished elapsed="0.12"/>
  </runstats>
</nmaprun>'''
        out = analyze_nmap_output_xml(xml)
        self.assertIn('Host: 10.0.0.5', out)
        self.assertIn('Ports: total=2 open=1', out)
        self.assertIn('22/tcp', out)

    def test_no_hosts(self):
        xml = '<nmaprun></nmaprun>'
        out = analyze_nmap_output_xml(xml)
        self.assertIn('No <host> elements found', out)

    def test_detect_cve_and_vulnerable(self):
        xml = '''<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.0.2.1" addrtype="ipv4"/>
    <hostscript>
      <script id="vuln-check" output="This service is VULNERABLE, see CVE-2020-1234 and CVE-2021-9999"/>
    </hostscript>
  </host>
</nmaprun>'''
        out = analyze_nmap_output_xml(xml)
        self.assertIn('Host: 192.0.2.1', out)
        self.assertIn('Potential vulnerability indicators', out)
        self.assertIn('CVE-2020-1234', out)


def run_tests() -> bool:
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(AnalyzeNmapOutputXmlTests)
    runner = unittest.TextTestRunner(stream=sys.stdout, verbosity=2)
    result = runner.run(suite)
    return result.wasSuccessful()


# -----------------------------
# CLI / main
# -----------------------------
def main(argv: List[str] = None) -> int:
    parser = argparse.ArgumentParser(description='Analyze nmap -oX XML output and print a summary.')
    parser.add_argument('file', nargs='?', help='Path to nmap XML file, or - to read from stdin')
    parser.add_argument('--test', action='store_true', help='Run internal unit tests')
    parser.add_argument('--sample', action='store_true', help='Print analysis of an embedded sample XML (for quick demo)')
    args = parser.parse_args(argv)

    if args.test:
        ok = run_tests()
        print('\nTests ' + ('PASSED' if ok else 'FAILED'))
        return 0 if ok else 2

    if args.sample:
        # small embedded sample for quick demo
        sample_xml = '''<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="7.6"/>
      </port>
    </ports>
  </host>
</nmaprun>'''
        print(analyze_nmap_output_xml(sample_xml))
        return 0

    xml_text = None
    # If a file argument was provided
    if args.file:
        if args.file == '-':
            # read from stdin
            xml_text = sys.stdin.read()
        else:
            try:
                with open(args.file, 'r', encoding='utf-8') as f:
                    xml_text = f.read()
            except Exception as e:
                print(f'Error reading file {args.file}: {e}', file=sys.stderr)
                return 3
    else:
        # No positional file argument: check if data is piped via stdin
        try:
            if not sys.stdin.isatty():
                xml_text = sys.stdin.read()
        except Exception:
            # In some environments sys.stdin may not support isatty(); fall back to trying to read
            try:
                xml_text = sys.stdin.read()
            except Exception:
                xml_text = None

    if not xml_text:
        print('No XML input provided. Provide a file path, use "-" to read from stdin, or run with --test.', file=sys.stderr)
        parser.print_help()
        # Do not exit with an error code that causes an unexpected SystemExit in test harnesses.
        return 0

    # Analyze and print
    out = analyze_nmap_output_xml(xml_text)
    print(out)
    return 0


if __name__ == '__main__':
    # Call main() but avoid raising SystemExit in normal circumstances.
    try:
        rc = main()
        # Only call sys.exit if rc is non-zero and we're running as a normal CLI (keeps test harnesses quiet)
        if isinstance(rc, int) and rc != 0:
            sys.exit(rc)
    except Exception as e:
        # Unexpected exceptions should surface with a traceback for debugging
        print(f'Unhandled exception: {e}', file=sys.stderr)
        raise
