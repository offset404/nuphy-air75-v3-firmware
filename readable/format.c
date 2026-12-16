/* Air75 diagnostic formatting. RV32 ILP32, soft float. Every sink receives
 * the full logical stream, even after truncation. Only the sink can discard
 * writes. The terminator is a separate call with its own (clipped) index. */
#include <float.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>

typedef void (*Output)(signed char, void *, unsigned index, unsigned limit);
extern void format_put(signed char, void *, unsigned, unsigned);
extern void format_ignore(signed char, void *, unsigned, unsigned);
extern void format_console(signed char, void *, unsigned, unsigned);
extern uint64_t u64_quotient(uint64_t, uint64_t);
extern uint64_t u64_remainder(uint64_t, uint64_t);
/* Use the image's conversion routines explicitly for non-finite inputs.
 * This build has no literal "nan" path. Ordinary casts there are undefined. */
extern int __fixdfsi(double);
extern unsigned __fixunsdfsi(double);

enum {
    ZERO = 1, LEFT = 2, PLUS = 4, SPACE = 8, HASH = 16, UPPER = 32,
    BYTE = 64, HALF = 128, LONG = 256, WIDE = 512, PRECISION = 1024,
    GENERAL = 2048, CAP = 32
};

static __attribute__((noinline)) unsigned pad_spaces(Output out, void *dest, unsigned pos,
                                                     unsigned limit, unsigned count)
{
    while (count--) out(' ', dest, pos++, limit);
    return pos;
}

unsigned emit_reversed(Output out, void *dest, unsigned pos, unsigned limit,
                       const char *digits, unsigned length, unsigned width, unsigned flags)
{
    unsigned spaces = width > length ? width - length : 0;
    if (!(flags & (LEFT | ZERO))) pos = pad_spaces(out, dest, pos, limit, spaces);
    while (length) out(digits[--length], dest, pos++, limit);
    if (flags & LEFT) pos = pad_spaces(out, dest, pos, limit, spaces);
    return pos;
}

static char sign_char(bool negative, unsigned flags)
{
    return negative ? '-' : (flags & PLUS) ? '+' : (flags & SPACE) ? ' ' : 0;
}

unsigned finish_integer(Output out, void *dest, unsigned pos, unsigned limit,
                        char *digits, unsigned n, unsigned negative, unsigned base,
                        unsigned precision, unsigned width, unsigned flags)
{
    char sign = sign_char(negative, flags);
    /* Firmware skips precision padding for left-aligned numbers. */
    if (!(flags & LEFT)) {
        if (width && sign && (flags & ZERO)) width--;
        while (n < precision && n < CAP) digits[n++] = '0';
        if (flags & ZERO)
            while (n < width && n < CAP) digits[n++] = '0';
    }
    if (flags & HASH) {
        if (!(flags & PRECISION) && n && (n == precision || n == width)) {
            n--;
            if (n && base == 16) n--;
        }
        if (base == 16 && n < CAP) digits[n++] = flags & UPPER ? 'X' : 'x';
        if (base == 2 && n < CAP) digits[n++] = 'b';
        if (n < CAP) digits[n++] = '0';
    }
    if (sign && n < CAP) digits[n++] = sign;
    return emit_reversed(out, dest, pos, limit, digits, n, width, flags);
}

unsigned format_fixed(Output, void *, unsigned, unsigned, double, unsigned, unsigned, unsigned);

/* Extract the exponent and a mantissa normalized to [1,2). This approximation
 * also runs on zero and subnormals in the device, with no special case. */
typedef union { double value; uint64_t bits; } Binary64;

static double decimal_scale(double magnitude, int *exponent)
{
    Binary64 input = { .value = magnitude };
    int binary = (int)(input.bits >> 52) - 1023;
    Binary64 mantissa = { .bits = (input.bits & UINT64_C(0xfffffffffffff))
                                  | UINT64_C(0x3ff0000000000000) };
    /* Linear approximation to log10 near 1.5. Keep grouping for RV32. */
    int decimal = (int)(binary * 0.301029995663981
                         + ((mantissa.value - 1.5) * 0.289529654602168 + 0.1760912590558));
    int power = (int)(decimal * 3.321928094887362 + 0.5);
    Binary64 two_to_power = { .bits = (uint64_t)(unsigned)(power + 1023) << 52 };
    /* Approximate exp(decimal * ln(10) - power * ln(2)) by a continued fraction. */
    double a = decimal * 2.302585092994046;
    double b = power * 0.6931471805599453;
    double x = a - b, square = x * x;
    double tail = square / (6.0 + square / (10.0 + square * (1.0 / 14.0)));
    double scale = two_to_power.value * (1.0 + (x + x) / (tail + ((2.0 - a) + b)));
    if (scale > magnitude) {
        decimal--;
        scale *= 0.1;
    }
    *exponent = decimal;
    return scale;
}

unsigned format_exponential(Output out, void *dest, unsigned pos, unsigned limit,
                            double value, unsigned precision, unsigned width, unsigned flags)
{
    if (value > DBL_MAX || value < -DBL_MAX)
        return format_fixed(out, dest, pos, limit, value, precision, width, flags);
    if (!(flags & PRECISION)) precision = 6;
    double magnitude = __builtin_fabs(value);
    int exponent;
    double scale = decimal_scale(magnitude, &exponent);
    unsigned suffix = (exponent < -99 || exponent > 99) ? 5 : 4;
    if (flags & GENERAL) {
        /* %g switches at absolute thresholds, independent of precision. */
        if (magnitude >= 1e-4 && magnitude < 1e6) {
            precision = (int)precision > exponent ? precision - exponent - 1 : 0;
            suffix = 0;
            exponent = 0;
            flags |= PRECISION;
        } else if ((flags & PRECISION) && precision) {
            precision--;
        }
    }
    unsigned field = width > suffix ? width - suffix : 0;
    if ((flags & LEFT) && suffix) field = 0;
    if (exponent) magnitude /= scale;
    unsigned start = pos;
    pos = format_fixed(out, dest, pos, limit, value < 0 ? -magnitude : magnitude,
                       precision, field, flags & ~GENERAL);
    if (!suffix) return pos;
    out((flags & UPPER) ? 'E' : 'e', dest, pos++, limit);
    unsigned size = exponent < 0 ? -exponent : exponent;
    char digits[CAP];
    unsigned n = 0;
    do {
        digits[n++] = '0' + size % 10;
        size /= 10;
    } while (size);
    pos = finish_integer(out, dest, pos, limit, digits, n, exponent < 0,
                         10, 0, suffix - 1, PLUS | ZERO);
    if (flags & LEFT)
        if (pos - start < width) pos = pad_spaces(out, dest, pos, limit, width - (pos - start));
    return pos;
}

unsigned format_fixed(Output out, void *dest, unsigned pos, unsigned limit,
                      double value, unsigned precision, unsigned width, unsigned flags)
{
    static const double powers[] = { 1, 10, 100, 1000, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9 };
    if (value < -DBL_MAX)
        return emit_reversed(out, dest, pos, limit, "fni-", 4, width, flags);
    if (value > DBL_MAX)
        return emit_reversed(out, dest, pos, limit, flags & PLUS ? "fni+" : "fni",
                             flags & PLUS ? 4 : 3, width, flags);
    if (value > 1e9 || value < -1e9)
        return format_exponential(out, dest, pos, limit, value, precision, width, flags);
    char sign = sign_char(value < 0, flags);
    if (value < 0) value = -value;
    if (!(flags & PRECISION)) precision = 6;
    char digits[CAP];
    unsigned n = 0;
    /* Beyond nine digits the least significant places are always zero.
     * Stop on exhaustion, avoiding a table over-read for precision > 41. */
    while (precision > 9 && n < CAP) {
        digits[n++] = '0';
        precision--;
    }
    if (n == CAP) return emit_reversed(out, dest, pos, limit, digits, n, width, flags);
    double scale = powers[precision];
    int whole = __fixdfsi(value);
    double scaled = (value - whole) * scale;
    unsigned fraction = __fixunsdfsi(scaled);
    double residue = scaled - fraction;
    if (residue > 0.5) {
        if (++fraction >= scale) {
            whole++;
            fraction = 0;
        }
    } else if (!(residue < 0.5) && (!fraction || (fraction & 1))) {
        /* Unordered compare also arrives here in the original. */
        fraction++;
    }
    if (!precision) {
        if (value - whole >= 0.5 && (whole & 1)) whole++;
    } else {
        do {
            digits[n++] = '0' + fraction % 10;
            fraction /= 10;
            precision--;
        } while (fraction && n < CAP);
        while (precision && n < CAP) {
            digits[n++] = '0';
            precision--;
        }
        if (n < CAP) digits[n++] = '.';
    }
    do {
        if (n == CAP) break;
        digits[n++] = '0' + whole % 10;
        whole /= 10;
    } while (whole);
    if ((flags & (ZERO | LEFT)) == ZERO) {
        if (width && sign) width--;
        while (n < width && n < CAP) digits[n++] = '0';
    }
    if (n < CAP && sign) digits[n++] = sign;
    return emit_reversed(out, dest, pos, limit, digits, n, width, flags);
}

static unsigned read_number(const char **cursor)
{
    unsigned number = 0;
    while (**cursor >= '0' && **cursor <= '9') {
        number = 10 * number + (**cursor - '0');
        ++*cursor;
    }
    return number;
}

static unsigned read_flags(const char **cursor)
{
    unsigned flags = 0;
    for (;;) {
        switch (**cursor) {
        case '0': flags |= ZERO; break;
        case '-': flags |= LEFT; break;
        case '+': flags |= PLUS; break;
        case ' ': flags |= SPACE; break;
        case '#': flags |= HASH; break;
        default: return flags;
        }
        ++*cursor;
    }
}

/* Fixed by the RV32 variadic ABI: size_t, ptrdiff_t and long use one word,
 * intmax_t and long long are aligned pairs. Narrow arguments are promoted. */
static unsigned length_flags(const char **cursor)
{
    const char *p = *cursor;
    switch (*p) {
    case 'h':
        *cursor += (p[1] == 'h' ? 2 : 1);
        return p[1] == 'h' ? HALF | BYTE : HALF;
    case 'l':
        *cursor += (p[1] == 'l' ? 2 : 1);
        return p[1] == 'l' ? LONG | WIDE : LONG;
    case 'j': ++*cursor; return WIDE;
    case 't': case 'z': ++*cursor; return LONG;
    default: return 0;
    }
}

static unsigned integer_field(Output out, void *dest, unsigned pos, unsigned limit,
                              char spec, va_list *args, unsigned precision,
                              unsigned width, unsigned flags)
{
    bool is_signed = spec == 'd' || spec == 'i';
    bool negative = false;
    uint64_t value;
    unsigned base = 10;
    if (spec == 'p') {
        flags |= ZERO | UPPER;
        base = 16;
        width = 2 * sizeof(void *);
        value = (uintptr_t)va_arg(*args, void *);
    } else {
        if (spec == 'x' || spec == 'X') base = 16;
        else if (spec == 'o') base = 8;
        else if (spec == 'b') base = 2;
        else flags &= ~HASH;
        if (!is_signed) flags &= ~(PLUS | SPACE);
        if (spec == 'X') flags |= UPPER;
        if (flags & PRECISION) flags &= ~ZERO;

        if (flags & WIDE) {
            if (is_signed) {
                int64_t signed_value = va_arg(*args, int64_t);
                negative = signed_value < 0;
                value = negative ? 0 - (uint64_t)signed_value : (uint64_t)signed_value;
            } else {
                value = va_arg(*args, uint64_t);
            }
        } else if (is_signed) {
            int word = flags & LONG ? va_arg(*args, long) : va_arg(*args, int);
            if (flags & BYTE) word = (int8_t)word;
            else if (flags & HALF) word = (int16_t)word;
            negative = word < 0;
            value = negative ? 0u - (unsigned)word : (unsigned)word;
        } else {
            unsigned word = flags & LONG ? va_arg(*args, unsigned long) : va_arg(*args, unsigned);
            if (flags & BYTE) word = (uint8_t)word;
            else if (flags & HALF) word = (uint16_t)word;
            value = word;
        }
    }
    char digits[CAP];
    unsigned n = 0;
    if (!value) flags &= ~HASH;
    if (value || !(flags & PRECISION)) {
        char first_letter = flags & UPPER ? 'A' : 'a';
        do {
            unsigned digit;
            if (value > UINT32_MAX) {
                digit = u64_remainder(value, base);
                value = u64_quotient(value, base);
            } else {
                digit = (unsigned)value % base;
                value = (unsigned)value / base;
            }
            digits[n++] = digit < 10 ? '0' + digit : first_letter + digit - 10;
        } while (value && n < CAP);
    }
    return finish_integer(out, dest, pos, limit, digits, n, negative, base,
                          precision, width, flags);
}

unsigned format_text(Output out, void *dest, unsigned limit, const char *fmt, va_list args)
{
    if (!dest) out = format_ignore;
    unsigned pos = 0;
    while (*fmt) {
        char spec = *fmt++;
        if (spec != '%') {
            out(spec, dest, pos++, limit);
            continue;
        }
        unsigned flags = read_flags(&fmt);
        unsigned width, precision = 0;
        if (*fmt == '*') {
            ++fmt;
            int requested = va_arg(args, int);
            if (requested < 0) flags |= LEFT;
            width = requested < 0 ? 0u - (unsigned)requested : (unsigned)requested;
        } else width = read_number(&fmt);
        if (*fmt == '.') {
            ++fmt;
            flags |= PRECISION;
            if (*fmt == '*') {
                ++fmt;
                int requested = va_arg(args, int);
                precision = requested < 0 ? 0 : (unsigned)requested;
            } else precision = read_number(&fmt);
        }
        flags |= length_flags(&fmt);
        spec = *fmt++;
        switch (spec) {
        case 'i': case 'd': case 'u': case 'x': case 'X': case 'o': case 'b': case 'p':
            pos = integer_field(out, dest, pos, limit, spec, &args, precision, width, flags);
            break;
        case 'f': case 'F':
            if (spec == 'F') flags |= UPPER;
            pos = format_fixed(out, dest, pos, limit, va_arg(args, double), precision, width, flags);
            break;
        case 'g': case 'G': case 'e': case 'E':
            if (spec == 'G' || spec == 'g') flags |= GENERAL;
            if (spec == 'E' || spec == 'G') flags |= UPPER;
            pos = format_exponential(out, dest, pos, limit, va_arg(args, double), precision, width, flags);
            break;
        case 's': case 'c': {
            char one;
            const char *s;
            unsigned n;
            if (spec == 'c') {
                one = va_arg(args, int);
                s = &one;
                n = 1;
            } else {
                s = va_arg(args, const char *);
                n = 0;
                while ((!(flags & PRECISION) || n < precision) && s[n]) n++;
            }
            if (!(flags & LEFT))
                if (n < width) pos = pad_spaces(out, dest, pos, limit, width - n);
            for (unsigned k = 0; k < n; k++) out(s[k], dest, pos++, limit);
            if (flags & LEFT)
                if (n < width) pos = pad_spaces(out, dest, pos, limit, width - n);
            break;
        }
        default: /* %% and unrecognized conversions emit the character itself. */
            out(spec, dest, pos++, limit);
            break;
        }
    }
    out(0, dest, pos < limit ? pos : limit - 1, limit);
    return pos;
}

unsigned console_printf(const char *fmt, ...)
{
    va_list args;
    char scratch;
    va_start(args, fmt);
    unsigned count = format_text(format_console, &scratch, UINT32_MAX, fmt, args);
    va_end(args);
    return count;
}

unsigned string_printf(char *dest, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    unsigned count = format_text(format_put, dest, UINT32_MAX, fmt, args);
    va_end(args);
    return count;
}
