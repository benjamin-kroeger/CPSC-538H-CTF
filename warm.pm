package warm;
use strict;
use warnings;
use nginx;
use Digest::MD5 qw(md5_hex);
use JSON::PP qw(encode_json);

# Globals (lazy)
our $FLAG;
our $BUF;
our $INITTED = 0;
our $REPEATS = 0;
our $CHUNK_LEN = 0;
my  @NEIGHBORS;

sub _build_chunk {
    my $padA = 'A' x 8192;
    my $padB = 'B' x 8192;
    return $padA . $FLAG . $padB;     # '.' for concat (not '+')
}

sub _init_once {
    return if $INITTED;
    $FLAG     = $ENV{FLAG} // 'flag{demo}';
    $REPEATS  = $ENV{REPEATS} ? int($ENV{REPEATS}) : 4096; # ~64MiB default
    $REPEATS  = 1 if $REPEATS < 1;

    my $chunk = _build_chunk();
    $CHUNK_LEN = length($chunk);
    $BUF = $chunk x $REPEATS;

    @NEIGHBORS = map { 'C' x 4096 } (1..512);
    $INITTED = 1;
}

# Force a fresh allocation for $BUF (so it lands *after* recent TLS allocations)
sub _regen {
    _init_once();
    undef $BUF;                               # free old big buffer
    my $chunk = _build_chunk();
    $BUF = $chunk x $REPEATS;                 # new allocation now
}

# Parse "4k,8k,12k,16k,24k" -> byte sizes
sub _parse_sizes {
    my ($s) = @_;
    my @out;
    for my $tok (split /,/, ($s // '')) {
        $tok =~ s/^\s+|\s+$//g; next unless length $tok;
        if ($tok =~ /^(\d+)\s*([kKmM]?)$/) {
            my ($n,$u)=($1,lc $2);
            my $b = $n * ($u eq 'm' ? 1048576 : $u eq 'k' ? 1024 : 1);
            push @out, $b if $b > 0;
        }
    }
    return @out;
}

# Allocate ephemeral blocks (freed at end) to shape free lists near TLS buffers
sub _temp_spray {
    my ($sizes_ref, $noise) = @_;
    my @tmp;
    my $total = 0;
    my $MAX   = 16 * 1024 * 1024;     # cap ~16MiB to avoid OOM in labs

    for my $sz (@$sizes_ref) {
        last if $total + $sz > $MAX;
        my $left = int($sz/2) - int(length($FLAG)/2); $left = 0 if $left < 0;
        my $right = $sz - $left - length($FLAG);      $right = 0 if $right < 0;
        push @tmp, ('S' x $left) . $FLAG . ('T' x $right);
        $total += $sz;
    }

    $noise ||= 0;
    for (1..$noise) {
        last if $total + 4096 > $MAX;
        push @tmp, 'N' x 4096;
        $total += 4096;
    }

    # @tmp freed on return; leaves tasty free lists behind
    return scalar @tmp;
}

# Find first occurrence of the flag in the big buffer (for probe)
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

    # JSON probe
    if ($q{probe}) {
        my $first = _first_pos();
        my $digest = md5_hex(substr($BUF, 0, 1<<20));
        my $out = {
            initted           => $INITTED ? 1 : 0,
            repeats           => $REPEATS,
            chunk_len         => $CHUNK_LEN,
            buf_len           => length($BUF),
            flag_len          => length($FLAG),
            first_flag_offset => $first,
            md5_first1MiB     => $digest
        };
        $r->send_http_header("application/json");
        return OK if $r->header_only;
        $r->print(encode_json($out));
        return OK;
    }

    # Optional: change repeats at runtime (?rep=2048) for experiments
    if (defined $q{rep} && $q{rep} =~ /^\d+$/ && $q{rep} > 0) {
        $REPEATS = int($q{rep});
    }

    # Fresh big allocation right now if requested
    _regen() if $q{regen};

    # Ephemeral churn/spray (?spray=4k,8k,12k,16k,24k&noise=64)
    if ($q{spray}) {
        my @sizes = _parse_sizes($q{spray});
        _temp_spray(\@sizes, ($q{noise} // 0));
    }

    # Light touch of persistent blocks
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
