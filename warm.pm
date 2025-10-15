package warm;
use strict;
use warnings;
use nginx;
use Digest::MD5 qw(md5_hex);   # core module on Debian
use JSON::PP qw(encode_json);  # core module on Debian

# Globals allocated lazily
our $FLAG;
our $BUF;
our $INITTED = 0;
our $REPEATS = 0;
our $CHUNK_LEN = 0;
my  @NEIGHBORS;

sub _init_once {
    return if $INITTED;

    $FLAG = $ENV{FLAG} // 'flag{demo}';

    my $PAD_A   = 'A' x 8192;
    my $PAD_B   = 'B' x 8192;
    my $chunk   = $PAD_A . $FLAG . $PAD_B;      # string concat is '.'
    $CHUNK_LEN  = length($chunk);

    $REPEATS = $ENV{REPEATS} ? int($ENV{REPEATS}) : 4096;  # ~64 MiB default
    $REPEATS = 1 if $REPEATS < 1;

    # Allocate the big repeated buffer now (first /warm hit only)
    $BUF = $chunk x $REPEATS;

    # Neighbor allocations near common sizes (helps allocator locality)
    @NEIGHBORS = map { 'C' x 4096 } (1..512);

    $INITTED = 1;
}

# tiny helper: first occurrence of $FLAG (avoids scanning all repeats)
sub _first_pos {
    my $pos = index($BUF, $FLAG);
    return ($pos >= 0) ? $pos : -1;
}

sub handler {
    _init_once();

    my $r = shift;
    my $args = $r->args // '';
    my %q = map {
        my ($k,$v)=split(/=/,$_,2);
        $v =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg if defined $v;
        $k => (defined $v ? $v : 1)
    } grep length, split /&/, $args;

    if ($q{probe}) {
        # We don’t print the flag, just prove it’s present and resident
        my $first = _first_pos();                       # offset of first FLAG
        my $digest = md5_hex(substr($BUF, 0, 1<<20));   # MD5 of first 1 MiB
        my $out = {
            initted           => $INITTED ? 1 : 0,
            repeats           => $REPEATS,
            chunk_len         => $CHUNK_LEN,
            buf_len           => length($BUF),
            flag_len          => length($FLAG),
            first_flag_offset => $first,    # >=0 means found
            md5_first1MiB     => $digest
        };
        $r->send_http_header("application/json");
        return OK if $r->header_only;
        $r->print(encode_json($out));
        return OK;
    }

    # Normal warm path: touch a few blocks so they’re “hot” in the heap
    my $acc = length($BUF);
    for (my $i = 0; $i < 64 && $i < @NEIGHBORS; $i++) {
        $acc += length($NEIGHBORS[$i]);
    }

    $r->send_http_header("text/plain");
    return OK if $r->header_only;
    $r->print("warmed:$acc\n");
    return OK;
}

1;
__END__
