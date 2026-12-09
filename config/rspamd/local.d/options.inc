local_addrs = ["127.0.0.0/8", "::1"];
tempdir = "/tmp";
dns {
  nameserver = ["9.9.9.9:53", "149.112.112.112:53"];
  timeout = 2s;
  retransmits = 2;
}
