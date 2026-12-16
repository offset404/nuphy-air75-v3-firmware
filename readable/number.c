/*
 * Integer-only numerical services of the Air75 image, for the editable build.
 * Inputs and results are IEEE bit patterns in the RV32 soft-float ABI. No
 * machine register annotations, compiler floating point operations or libm.
 * Shared arithmetic prioritizes readability over reproducing the original
 * speed. The two formats use the same normalized fixed-point significand.
 */
#include <stdbool.h>
#include <stdint.h>

typedef uint64_t Wide;
typedef uint32_t Word;
#define BIT(k) (UINT64_C(1) << (k))

/* A normalized significand is in [1,2), with the units bit at bit 55.
 * That leaves three guard/round/sticky bits for binary64. */
enum { UNIT_BIT=55, SPECIAL=4096 };
#define UNIT BIT(UNIT_BIT)
typedef struct {
    Wide significand;
    int exponent;              /* unbiased power of two, or SPECIAL */
    bool negative;
} Number;
typedef struct {
    unsigned fraction;
    int bias;
    Wide sign, infinity;
} Format;
static const Format single={23,127,BIT(31),UINT64_C(0x7f800000)};
static const Format binary64={52,1023,BIT(63),UINT64_C(0x7ff0000000000000)};
static Wide quiet_nan(const Format *f)
{
    return f->infinity | BIT(f->fraction-1);
}
static Wide shift_sticky(Wide v, unsigned n)
{
    if (!n) return v;
    if (n>=64) return v!=0;
    return (v>>n) | ((v & (BIT(n)-1))!=0);
}
static Number unpack(Wide raw, const Format *f)
{
    unsigned field=(unsigned)((raw & f->infinity)>>f->fraction);
    Wide sig=(raw & (BIT(f->fraction)-1)) << (UNIT_BIT-f->fraction);
    Number x={sig, (int)field-f->bias, (raw & f->sign)!=0};
    if (field==(unsigned)(2*f->bias+1)) x.exponent=SPECIAL;
    else if (field) x.significand|=UNIT;
    else if (sig) {
        ++x.exponent;
        while (x.significand<UNIT) {
            x.significand<<=1;
            --x.exponent;
        }
    }
    return x;
}

/* Pack once, with round-to-nearest and ties to even, including gradual
 * underflow. A carry out of the retained significand increments the exponent. */
static Wide pack(bool negative, int e, Wide sig, const Format *f)
{
    Wide sign=negative ? f->sign : 0;
    if (!sig) return sign;
    if (sig>=2*UNIT) { sig=shift_sticky(sig,1); ++e; }
    while (sig<UNIT) { sig<<=1; --e; }
    if (e>f->bias) return sign | f->infinity;
    if (e<1-f->bias) {
        sig=shift_sticky(sig,(unsigned)(1-f->bias-e));
        e=1-f->bias;
    }
    unsigned discard=UNIT_BIT-f->fraction;
    Wide half=BIT(discard-1);
    Wide tail=sig & (2*half-1);
    Wide rounded=sig>>discard;
    if (tail>half || (tail==half && (rounded&1))) ++rounded;
    /* The implicit bit is included in rounded. */
    return sign | (((Wide)(e+f->bias-1)<<f->fraction) + rounded);
}
static bool nan_value(Number x){return x.exponent==SPECIAL && x.significand;}
static bool zero_value(Number x){return x.exponent!=SPECIAL && !x.significand;}

static Wide sum(Wide a, Wide b, const Format *f)
{
    Number x=unpack(a,f),y=unpack(b,f);
    if (nan_value(x) || nan_value(y)) return quiet_nan(f);
    if (x.exponent==SPECIAL || y.exponent==SPECIAL) {
        if (x.exponent==y.exponent && x.negative!=y.negative) return quiet_nan(f);
        return x.exponent==SPECIAL ? a : b;
    }
    if (!x.significand) return y.significand ? b : (a&b);
    if (!y.significand) return a;
    if (x.exponent<y.exponent ||
        (x.exponent==y.exponent && x.significand<y.significand)) {
        Number swap=x; x=y; y=swap;
    }
    Wide small=shift_sticky(y.significand,(unsigned)(x.exponent-y.exponent));
    Wide sig=x.negative==y.negative ? x.significand+small : x.significand-small;
    if (!sig) return 0;
    return pack(x.negative,x.exponent,sig,f);
}

/* Fixed-point multiplication with a sticky bit, without a 128-bit type. */
static Wide product_bits(Wide left, Wide right)
{
    Wide product=0;
    bool sticky=false;
    for (unsigned i=0;i<UNIT_BIT;i++) {
        if (right&1) product+=left;
        right>>=1;
        sticky |= (product&1)!=0;
        product>>=1;
    }
    return (product+left) | sticky;
}
static Wide quotient_bits(Wide numerator, Wide denominator)
{
    Wide answer=0;
    for (unsigned i=0;i<=UNIT_BIT;i++) {
        answer<<=1;
        if (numerator>=denominator) {
            ++answer;
            numerator-=denominator;
        }
        numerator<<=1;
    }
    return answer | (numerator!=0);
}
static Wide scale(Wide a, Wide b, const Format *f, bool divide)
{
    Number x=unpack(a,f), y=unpack(b,f);
    Wide sign=(a^b)&f->sign;
    if (nan_value(x) || nan_value(y)) return quiet_nan(f);
    bool left_big=x.exponent==SPECIAL, right_big=y.exponent==SPECIAL;
    bool left_zero=zero_value(x), right_zero=zero_value(y);
    if (divide) {
        if ((left_big && right_big) || (left_zero && right_zero)) return quiet_nan(f);
        if (left_big || right_zero) return sign|f->infinity;
        if (right_big || left_zero) return sign;
        int e=x.exponent-y.exponent;
        if (x.significand<y.significand) { x.significand<<=1; --e; }
        return pack(sign!=0,e,quotient_bits(x.significand,y.significand),f);
    }
    if ((left_big && right_zero) || (right_big && left_zero)) return quiet_nan(f);
    if (left_big || right_big) return sign|f->infinity;
    if (left_zero || right_zero) return sign;
    return pack(sign!=0,x.exponent+y.exponent,
                product_bits(x.significand,y.significand),f);
}
static int compare_bits(Wide a,Wide b,const Format *f,int unordered)
{
    Wide x=a & ~f->sign, y=b & ~f->sign;
    if (x>f->infinity || y>f->infinity) return unordered;
    if (a==b || !(x|y)) return 0;
    if ((a^b)&f->sign) return a&f->sign ? -1 : 1;
    return ((x<y) != ((a & f->sign)!=0)) ? -1 : 1;
}

static Wide from_word(Word value,bool is_signed,const Format *f)
{
    bool negative=is_signed && (value>>31);
    Word magnitude=negative ? 0u-value : value;
    return pack(negative,31,(Wide)magnitude<<(UNIT_BIT-31),f);
}
static Word to_word(Wide bits,bool is_signed,const Format *f)
{
    Number x=unpack(bits,f);
    if (x.exponent<0 || (!is_signed && x.negative)) return 0;
    if (is_signed && x.exponent>=31)
        return x.negative ? UINT32_C(0x80000000) : INT32_MAX;
    if (x.exponent>=32) return UINT32_MAX;
    Word whole=x.significand>>(UNIT_BIT-x.exponent);
    return x.negative ? 0u-whole : whole;
}
static Wide convert(Wide bits,const Format *from,const Format *to)
{
    Number n=unpack(bits,from);
    if (n.exponent==SPECIAL) {
        if (!n.significand) return (n.negative ? to->sign : 0) | to->infinity;
        if (to==&single) return quiet_nan(to);
        return (n.negative ? to->sign : 0) | quiet_nan(to) |
               (n.significand>>(UNIT_BIT-to->fraction));
    }
    return pack(n.negative,n.exponent,n.significand,to);
}

/* Unsigned long division without relying on the library being reconstructed. */
static Wide long_division(Wide value,Wide divisor,bool remainder)
{
    bool div_zero=!divisor;
    if (div_zero) {
        /* Observed RV32 helper's exceptional path: one leading quotient
         * word is issued before reduction by the unsigned 32-bit maximum. */
        divisor=UINT32_MAX;
        value+=BIT(32);
    }
    Wide quotient=0,weight=1;
    while (divisor<=(value>>1)) { divisor<<=1; weight<<=1; }
    while (weight) {
        if (value>=divisor) { value-=divisor; quotient|=weight; }
        divisor>>=1;
        weight>>=1;
    }
    if (remainder) return value;
    return div_zero ? BIT(32) | (Word)quotient : quotient;
}

Wide u64_quotient(Wide x,Wide y){return long_division(x,y,false);}
Wide u64_remainder(Wide x,Wide y){return long_division(x,y,true);}
Wide f64_add(Wide x,Wide y){return sum(x,y,&binary64);}
Wide f64_sub(Wide x,Wide y){return sum(x,y^binary64.sign,&binary64);}
Wide f64_mul(Wide x,Wide y){return scale(x,y,&binary64,false);}
Wide f64_div(Wide x,Wide y){return scale(x,y,&binary64,true);}
int f64_cmp_ge(Wide x,Wide y){return compare_bits(x,y,&binary64,-2);}
int f64_cmp_le(Wide x,Wide y){return compare_bits(x,y,&binary64,2);}
/* C signatures of the explicit soft-float imports in format and power.
 * Reinterpretation retains every IEEE bit, including NaN payloads. */
typedef union { double value; Wide bits; } DoubleBits;
typedef union { float value; Word bits; } SingleBits;
int f64_to_i32(double x){return (int)to_word((DoubleBits){.value=x}.bits,true,&binary64);}
Word f64_to_u32(double x){return to_word((DoubleBits){.value=x}.bits,false,&binary64);}
Wide i32_to_f64(Word x){return from_word(x,true,&binary64);}
Wide u32_to_f64(Word x){return from_word(x,false,&binary64);}
Word f32_add(Word x,Word y){return sum(x,y,&single);}
Word f32_sub(Word x,Word y){return sum(x,y^single.sign,&single);}
Word f32_mul(Word x,Word y){return scale(x,y,&single,false);}
Word f32_div(Word x,Word y){return scale(x,y,&single,true);}
int f32_cmp_le(Word x,Word y){return compare_bits(x,y,&single,2);}
Word f32_to_u32(float x){return to_word((SingleBits){.value=x}.bits,false,&single);}
Word i32_to_f32(Word x){return from_word(x,true,&single);}
Word u32_to_f32(Word x){return from_word(x,false,&single);}
Wide f32_to_f64(Word x){return convert(x,&single,&binary64);}
Word f64_to_f32(Wide x){return convert(x,&binary64,&single);}
Word leading_zero_count(Word v)
{
    Word count=0;
    if (!v) return 32;
    while (!(v & UINT32_C(0x80000000))) { ++count; v<<=1; }
    return count;
}

/* A 32-bit GCC toolchain may lower variable 64-bit shifts to these helpers.
 * No arm of either expression shifts a 32-bit value by 32 or more. */
#if defined(__riscv) && __riscv_xlen == 32
Wide __lshrdi3(Wide x, int count)
{
    unsigned n=(unsigned)count&63;
    Word hi=x>>32, lo=(Word)x;
    if (!n) return x;
    if (n>=32) return hi>>(n-32);
    return ((Wide)(hi>>n)<<32) | (hi<<(32-n)) | (lo>>n);
}
Wide __ashldi3(Wide x, int count)
{
    unsigned n=(unsigned)count&63;
    Word hi=x>>32, lo=(Word)x;
    if (!n) return x;
    if (n>=32) return (Wide)(lo<<(n-32))<<32;
    return ((Wide)((hi<<n)|(lo>>(32-n)))<<32) | (lo<<n);
}
#endif
