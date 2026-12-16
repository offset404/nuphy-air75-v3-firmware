/* The LED driver uses GRB byte order. Hue is circular with 43 units
 * per sector. Brightness is limited to 200 before going back to GRB. */
#include <stdint.h>
static uint32_t pack_grb(unsigned red,unsigned green,unsigned blue) {
    return green | red<<8 | blue<<16;
}
static unsigned scale(unsigned value,unsigned factor) {
    return (value*factor+127)/255;
}
uint32_t hsv_to_grb(uint32_t hsv) {
    unsigned hue=(uint8_t)hsv, saturation=(uint8_t)(hsv>>8);
    unsigned v=(uint8_t)(((uint8_t)(hsv>>16)*255+100)/200);
    if (saturation==0) return pack_grb(v,v,v);
    unsigned phase=(hue%43)*6;
    unsigned low=scale(v,255-saturation);
    unsigned down=scale(v,255-saturation*phase/255);
    unsigned up=scale(v,255-saturation*(255-phase)/255);
    switch (hue/43) {
        case 0: return pack_grb(v,up,low);
        case 1: return pack_grb(down,v,low);
        case 2: return pack_grb(low,v,up);
        case 3: return pack_grb(low,down,v);
        case 4: return pack_grb(up,low,v);
        default:return pack_grb(v,low,down);
    }
}
uint32_t grb_to_hsv(uint32_t grb) {
    int g=(uint8_t)grb, r=(uint8_t)(grb>>8), b=(uint8_t)(grb>>16);
    int high=r>g ? r:g, low=r<g ? r:g;
    if (b>high) high=b;
    if (b<low) low=b;
    unsigned value=high*200/255;
    int chroma=high-low;
    if (!chroma) return value<<16;
    unsigned saturation=(unsigned)(((float)chroma/high)*255.0f+0.5f);
    float sector;
    if (r==high) sector=(float)(g-b)/chroma;
    else if (g==high) sector=(float)(b-r)/chroma+2.0f;
    else sector=(float)(r-g)/chroma+4.0f;
    float hue=sector*43.0f;
    if (hue<0) hue+=255.0f;
    return (value<<16)|(saturation<<8)|(uint8_t)(unsigned)(hue+0.5f);
}
