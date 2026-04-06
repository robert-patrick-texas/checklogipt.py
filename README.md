This Python script parses Linux iptables log events from syslog or systemd journal, summarizes selected fields, generates output in table, csv or json format to display and can send email alerts for matching events.

Optional whitelist is supported, for use when monitoring tools, vulnerability scanners or other sources aren't intended to trigger an alert from iptables logged events.
