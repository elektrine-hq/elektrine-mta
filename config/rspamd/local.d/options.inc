local_addrs = ["127.0.0.0/8", "::1"];
tempdir = "/tmp";
dns {
  nameserver = ["1.1.1.1:53", "9.9.9.9:53"];
  timeout = 2s;
  retransmits = 2;
}
