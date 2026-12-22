#!/usr/bin/env perl
#tags = ["redis", "example"]
#services = ["redis"]
#call_format = "perl {{script}} {{ip}} {{each_port}}"

# Finds Redis servers that answer without a password.
use strict;
use warnings;
use IO::Socket::IP;

my ($ip, $port) = @ARGV;
my $socket = IO::Socket::IP->new(PeerHost => $ip, PeerPort => $port, Timeout => 5)
    or die "$ip port $port: $@\n";

print $socket "PING\r\n";
my $answer = <$socket> // "";
$answer =~ s/\s+$//;
print "$ip port $port: ", $answer eq "+PONG" ? "open to everyone" : "protected ($answer)", "\n";
