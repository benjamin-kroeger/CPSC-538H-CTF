package warm;
use strict;
use warnings;
use nginx;
use Digest::MD5 qw(md5_hex);
use JSON::PP qw(encode_json);
use MIME::Base64 qw(encode_base64url decode_base64url);

# Globals (lazy)
our $FLAG;
our $BUF;
our $INITTED = 0;
our $REPEATS = 0;
our $CHUNK_LEN = 0;
my  @NEIGHBORS;

# ---------- utils ----------
# XOR a string with a key (repeating key if needed)
sub _xor_string {
    my ($data, $key) = @_;
    return '' unless defined $data && defined $key && length($key);

    my $out = '';
    my $kl  = length($key);
    for my $i (0 .. length($data) - 1) {
        my $db = ord(substr($data, $i, 1));
        my $kb = ord(substr($key,  $i % $kl, 1));
        $out  .= chr($db ^ $kb);
    }
    return $out;
}

# Rotate each byte left by 1 (rol1); reversible with rotr1
sub _rotl_bytes {
    my ($s) = @_;
    my $out = '';
    for my $i (0 .. length($s) - 1) {
        my $b = ord(substr($s, $i, 1));
        my $r = (($b << 1) & 0xFF) | (($b >> 7) & 0x01);
        $out .= chr($r);
    }
    return $out;
}
sub _rotr_bytes {
    my ($s) = @_;
    my $out = '';
    for my $i (0 .. length($s) - 1) {
        my $b = ord(substr($s, $i, 1));
        my $r = (($b >> 1) & 0x7F) | (($b & 0x01) << 7);
        $out .= chr($r);
    }
    return $out;
}

# Default XOR key from client IP (fallback if no ?secret= provided)
sub _get_xor_key_from_ip {
    my ($r) = @_;
    my $ip = $r->variable('remote_addr') // '127.0.0.1';
    return md5_hex($ip);
}

# ---------- content builders ----------
# Build one chunk, embedding FLAG (b64url(rotl1(xor(...)))) and NAME
sub _build_chunk {
    my ($xor_key, $student_name) = @_;

    my $padA = 'A' x 8192;
    my $padB = 'B' x 8192;

    my $flagr = "FLAG=>";
    my $flagl = "<=FLAG";

    # XOR -> ROL1 -> Base64URL
    my $flag_data = $FLAG;
    if (defined $xor_key && length $xor_key) {
        $flag_data = _xor_string($FLAG, $xor_key);
        $flag_data = _rotl_bytes($flag_data);
        $flag_data = encode_base64url($flag_data);  # ASCII-safe
    } else {
        # even without key, still make printable & consistent
        $flag_data = encode_base64url(_rotl_bytes($flag_data));
    }

    my $marker = $flagr . $flag_data . ";NAME=" . ($student_name // '') . $flagl;

    return $padA . $marker . $padB;
}

sub _init_once {
    return if $INITTED;
    $FLAG     = $ENV{FLAG} // 'flag{demo}';
    $REPEATS  = $ENV{REPEATS} ? int($ENV{REPEATS}) : 4096; # ~64MiB default
    $REPEATS  = 1 if $REPEATS < 1;

    my $chunk = _build_chunk(undef, undef);
    $CHUNK_LEN = length($chunk);
    $BUF = $chunk x $REPEATS;

    @NEIGHBORS = map { 'C' x 4096 } (1..512);
    $INITTED = 1;
}

# Force a fresh allocation for $BUF with XOR key + student name
sub _regen {
    my ($xor_key, $student_name) = @_;
    _init_once();
    undef $BUF;
    my $chunk = _build_chunk($xor_key, $student_name);
    $BUF = $chunk x $REPEATS;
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

# Allocate ephemeral blocks with the same marker
sub _temp_spray {
    my ($sizes_ref, $noise, $xor_key, $student_name) = @_;
    my @tmp;
    my $total = 0;
    my $MAX   = 16 * 1024 * 1024;

    my $marker = substr(_build_chunk($xor_key, $student_name), 8192, -8192);

    for my $sz (@$sizes_ref) {
        last if $total + $sz > $MAX;
        my $left  = int($sz/2) - int(length($marker)/2); $left  = 0 if $left  < 0;
        my $right = $sz - $left - length($marker);       $right = 0 if $right < 0;
        push @tmp, ('S' x $left) . $marker . ('T' x $right);
        $total += $sz;
    }

    $noise ||= 0;
    for (1..$noise) {
        last if $total + 4096 > $MAX;
        push @tmp, 'N' x 4096;
        $total += 4096;
    }
    return scalar @tmp;
}

# Find first occurrence of the printable "FLAG=>" marker (for probe)
sub _first_pos {
    my $pos = index($BUF, "FLAG=>");
    return ($pos >= 0) ? $pos : -1;
}

# ---------- handler ----------
sub handler {
    _init_once();

    my $r = shift;
    my $args = $r->args // '';
    my %q = map {
        my ($k,$v)=split(/=/,$_,2);
        $v =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg if defined $v;
        $k => (defined $v ? $v : 1)
    } grep length, split /&/, $args;

    # XOR key from query ?secret=... (fallback to md5(ip))
    my $provided_secret = defined $q{secret} ? $q{secret} : undef;
    my $xor_key = (defined $provided_secret && length $provided_secret)
                    ? $provided_secret
                    : _get_xor_key_from_ip($r);

    # Student name from query ?name=...
    my $student_name = defined $q{name} ? $q{name} : '';

    # JSON probe
    if ($q{probe}) {
        my $first  = _first_pos();
        my $digest = md5_hex(substr($BUF, 0, 1<<20));
        my $out = {
            initted            => $INITTED ? 1 : 0,
            repeats            => $REPEATS,
            chunk_len          => $CHUNK_LEN,
            buf_len            => length($BUF),
            flag_len           => length($FLAG),
            first_flag_offset  => $first,
            md5_first1MiB      => $digest,
            xor_key_source     => (defined $provided_secret ? 'query.secret' : 'md5(ip)'),
            xor_key_preview    => (defined $provided_secret ? $provided_secret : _get_xor_key_from_ip($r)),
            your_ip            => $r->variable('remote_addr'),
            name               => $student_name,
            scheme             => 'FLAG=>base64url(rotl1(xor(flag,key)));NAME=...<=FLAG',
        };
        $r->send_http_header("application/json");
        return OK if $r->header_only;
        $r->print(encode_json($out));
        return OK;
    }

    # Optional: change repeats
    if (defined $q{rep} && $q{rep} =~ /^\d+$/ && $q{rep} > 0) {
        $REPEATS = int($q{rep});
    }

    # Fresh big allocation now with XOR+NAME if requested
    _regen($xor_key, $student_name) if $q{regen};

    # Ephemeral churn/spray
    if ($q{spray}) {
        my @sizes = _parse_sizes($q{spray});
        _temp_spray(\@sizes, ($q{noise} // 0), $xor_key, $student_name);
    }

    # Light touch of persistent blocks
    my $acc = length($BUF);
    for (my $i = 0; $i < 64 && $i < @NEIGHBORS; $i++) {
        $acc += length($NEIGHBORS[$i]);
    }

    $r->send_http_header("text/plain");
    return OK if $r->header_only;
    $r->print("warmed:$acc (key_src:" . (defined $provided_secret ? 'query.secret' : 'md5(ip)') .
              ", name:$student_name)\n");
    return OK;
}

1;
__END__
