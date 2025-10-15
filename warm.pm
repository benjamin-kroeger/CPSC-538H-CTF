package warm;
use strict;
use warnings;
use nginx;

# Big, padded, repeated flag buffer (persists with the embedded Perl VM)
our $FLAG    = $ENV{CTF_FLAG} // 'flag{demo}';
my  $PAD_A   = 'A' x 8192;
my  $PAD_B   = 'B' x 8192;
my  $CHUNK   = $PAD_A . $FLAG . $PAD_B;
my  $REPEATS = $ENV{REPEATS} ? int($ENV{REPEATS}) : 2048;   # ~32MB default
our $BUF     = $CHUNK x $REPEATS;

# Populate nearby freelist sizes
my @neighbors = map { 'C' x 4096 } (1..512);

sub handler {
    my $r = shift;

    # Touch the buffers right before your heartbeat
    my $acc = length($BUF);
    for (my $i = 0; $i < 64; $i++) { $acc += length($neighbors[$i]); }

    $r->send_http_header("text/plain");
    return OK if $r->header_only;
    $r->print("warmed:$acc\n");  # keep-alive by default; same TLS socket stays open
    return OK;
}

1;
__END__
