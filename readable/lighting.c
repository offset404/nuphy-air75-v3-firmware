/* Air75 lighting pipeline. The effect loop visits four 21-LED pages.
 * PWM routing also covers the remaining 20 outputs. */
#include "pwm.h"
#include "key_devices.h"
#include <stdbool.h>

enum { ROWS=6, COLS=16, PAGE_SIZE=21, HISTORY=8 };
typedef struct { byte x,y; } Point;
typedef struct { byte row,col; } Cell;
typedef struct { byte g,r,b; } Pixel;
typedef struct { byte page,mask,init; } Slice;
typedef struct {
    byte led[ROWS][COLS];
    Point position[OUTPUTS];
    byte flags[OUTPUTS];
} LightLayout;
typedef struct {
    byte count, x[HISTORY], y[HISTORY], led[HISTORY], age[HISTORY][2];
} HitHistory;

extern const LightLayout led_layout;
extern void (*const set_led)(unsigned id,unsigned r,unsigned g,unsigned b);
/* The persisted settings block is eight bytes at offset 24. The factory
 * defaults replace only the leading six bytes, leaving the tail intact. */
extern LightSettings lighting_settings;
#define effect (lighting_settings.color)
extern uint32_t light_time;
extern uint16_t fast_seed;
extern byte reverse_phase,rainbow,decay_tick,drop_tick;
extern uint32_t sparkle_step;
extern byte rain[ROWS][COLS];
extern HitHistory hit_history;
extern unsigned rand31(void);
extern unsigned additional_lights(unsigned row,unsigned col,byte *indices);
extern unsigned effects_enabled(void);
extern const byte wave[8],group_count[8],group_rates[5];
extern const Cell group_cells[8][25];
extern byte background[3],selected_group,foreground[4];
extern Pixel custom[KEYS];

void led_pwm(unsigned id,unsigned r,unsigned g,unsigned b) {
    const Route *route=&channel_routes[id];
    PwmBank *bank=&pwm[route->bank&3];
    byte *channels=bank->channels;
    if (channels[route->red]==r && channels[route->green]==g && channels[route->blue]==b) return;
    channels[route->red]=r;
    channels[route->green]=g;
    channels[route->blue]=b;
    bank->dirty=1;
}

static uint32_t grb(unsigned r,unsigned g,unsigned b) {
    return (r<<8)|g|(b<<16);
}
static uint32_t pack_hsv(byte h,byte s,byte v) {
    return h|(s<<8)|(v<<16);
}

/* Effect colors use floor division by 256, distinct from hsv_to_grb. */
static __attribute__((noinline)) uint32_t convert_fast(uint32_t hsv) {
    unsigned h=(byte)hsv,s=(byte)(hsv>>8),v=(byte)(hsv>>16);
    if (!s) return grb(v,v,v);
    unsigned sector=h*6/255;
    unsigned phase=(byte)((2*h-85*sector)*3);
    unsigned low=(255-s)*v>>8;
    unsigned down=(255-(s*phase>>8))*v>>8;
    unsigned up=(255-((255-phase)*s>>8))*v>>8;
    switch (sector) {
        case 0: case 6:return grb(v,up,low);
        case 1:return grb(down,v,low);
        case 2:return grb(low,v,up);
        case 3:return grb(low,down,v);
        case 4:return grb(up,low,v);
        default:return grb(v,low,down);
    }
}

uint32_t quick_grb(uint32_t hsv) { return convert_fast(hsv); }

uint32_t effect_grb(uint32_t hsv) {
    return quick_grb(hsv);
}

static byte vivid(byte saturation) {
    return rainbow==1 && !saturation ? 255 : saturation;
}

/* Signed coordinates relative to the center. Approximate atan2 in turns/256. */
static int polar_angle(int x,int y) {
    if (!y) return x<0?128:0;
    int ay=y<0?-y:y;
    int angle=x<0 ? 96-(x+ay)*32/(ay-x) : 32-(x-ay)*32/(ay+x);
    return y>0?-angle:angle;
}
uint32_t radial_hsv(uint32_t hsv,int x,int y,unsigned phase,unsigned time) {
    byte base=phase-time;
    byte s=vivid(hsv>>8),v=hsv>>16;
    if (!y) {
        byte h=base-(x<0?128:0);
        return pack_hsv(h,s,rainbow==1?v:h);
    }
    int angle=polar_angle(x,y);
    if (rainbow!=1) v=base+(reverse_phase==1?-angle:angle);
    return pack_hsv(base+angle,s,v);
}

__attribute__((noinline)) void paint(unsigned id,unsigned r,unsigned g,unsigned b) {
    if (id==83) {
        g=g*150/255;
        b=b*150/255;
    }
    set_led(id,r,g,b);
}
void fill_lights(unsigned r,unsigned g,unsigned b) {
    for (unsigned i=0;i<OUTPUTS;i++) paint(i,r,g,b);
}
static void paint_grb(unsigned id,uint32_t pixel) {
    paint(id,(byte)(pixel>>8),(byte)pixel,(byte)(pixel>>16));
}

static unsigned first(const Slice *p) { return (byte)(p->page*PAGE_SIZE); }
static unsigned limit(const Slice *p) { return (byte)(first(p)+PAGE_SIZE); }
static bool more(const Slice *p) { return limit(p)<KEYS; }
static bool eligible(const Slice *p,unsigned i) { return p->mask&led_layout.flags[i]; }

static bool solid(const Slice *p,Effect color,byte filter) {
    uint32_t pixel=quick_grb(pack_hsv(color.hue,color.saturation,color.value));
    for (unsigned i=first(p);i<limit(p) && i<KEYS;i++) {
        if (eligible(p,i)) paint_grb(i,(filter&led_layout.flags[i])?pixel:0);
    }
    return more(p);
}
bool solid_slice(const Slice *p) { return solid(p,effect,255); }
static bool flagged(const Slice *p,byte filter) {
    Effect color=effect;
    color.saturation=vivid(color.saturation);
    return solid(p,color,filter);
}
bool flag2_slice(const Slice *p) { return flagged(p,2); }
bool flag1_slice(const Slice *p) { return flagged(p,1); }

bool gradient_slice(const Slice *p) {
    for (unsigned i=first(p);i<limit(p) && i<KEYS;i++) {
        if (!eligible(p,i)) continue;
        unsigned x=led_layout.position[i].x;
        byte h=effect.hue,v=effect.value;
        if (rainbow==1) h=-x;
        else v=(256-x)*v>>8;
        paint_grb(i,quick_grb(pack_hsv(h,vivid(effect.saturation),v)));
    }
    return more(p);
}

bool custom_slice(const Slice *p) {
    unsigned v=effect.value;
    for (unsigned i=first(p);i<limit(p) && i<KEYS;i++) {
        if (!eligible(p,i)) continue;
        Pixel color=custom[i];
        paint(i,color.r*v/255,color.g*v/255,color.b*v/255);
    }
    return more(p);
}

/* Reflect a four-segment quarter wave, then interpolate the segment. */
static unsigned phase_at(unsigned speed) { return (uint16_t)light_time*(speed>>3)>>8; }
static unsigned pulse(byte phase) {
    unsigned fraction=phase&15;
    if (phase&64) {
        phase=~phase;
        fraction=(phase&15)+1;
    }
    unsigned k=(phase>>3)&6;
    unsigned level=wave[k]+(wave[k+1]*fraction>>4);
    return 2*(level&127);
}
bool breathe_slice(const Slice *p) {
    Effect color=effect;
    if (color.speed) {
        unsigned cycle=phase_at(color.speed);
        color.value=pulse(cycle)*color.value>>8;
        if (rainbow==1) color.hue=cycle>>2;
        color.saturation=vivid(color.saturation);
    }
    return solid(p,color,255);
}

static byte random_byte(void) {
    fast_seed=fast_seed*0x805+0x3619;
    return (fast_seed>>8)+fast_seed;
}
static void clear_keys(void) {
    for (unsigned i=0;i<KEYS;i++) paint(i,0,0,0);
}
static unsigned speed_band(void) { return (effect.speed+1)>>6; }
bool sparkle_slice(const Slice *p) {
    if (!effect.value) return solid_slice(p);
    if (p->init) clear_keys();
    else if (sparkle_step++%(5-speed_band())==0) {
        unsigned id=random_byte()*KEYS>>8;
        if (eligible(p,id)) {
            byte h=effect.hue,v=effect.value;
            unsigned offset=(random_byte()&3)*45;
            if (rainbow==1) h+=h>=180?-offset:offset;
            else v+=v>=180?-offset:offset;
            paint_grb(id,quick_grb(pack_hsv(h,vivid(effect.saturation),v)));
        }
    }
    return more(p);
}

static unsigned amplitude(unsigned speed) {
    return speed ? pulse(phase_at(speed))*255>>8 : 255;
}
static bool in_group(unsigned id) {
    if (selected_group>=8) return false;
    for (unsigned j=0;j<group_count[selected_group];j++) {
        Cell key=group_cells[selected_group][j];
        if (key.row<ROWS && key.col<COLS && led_layout.led[key.row][key.col]==id) return true;
    }
    return false;
}
bool group_slice(const Slice *p) {
    unsigned rate=foreground[3]<4 ? foreground[3]:4;
    unsigned base=amplitude(effect.speed);
    unsigned accent=rate==4-speed_band()?base:amplitude(group_rates[rate]);
    for (unsigned i=first(p);i<limit(p) && i<KEYS;i++) {
        if (!eligible(p,i)) continue;
        bool highlight=in_group(i);
        byte *color=highlight?foreground:background;
        unsigned v=(highlight?accent:base)*effect.value>>8;
        paint(i,color[0]*v>>8,color[1]*v>>8,color[2]*v>>8);
    }
    return more(p);
}

static unsigned key_lights(unsigned row,unsigned col,byte *ids) {
    unsigned n=additional_lights(row,col,ids);
    byte primary=led_layout.led[row][col];
    if (primary!=255) ids[n++]=primary;
    return n;
}

/* A moving drop has full brightness. Cells it leaves behind decay in place.
 * Processing rows bottom-up keeps a drop from moving twice in one frame. */
static void advance_drops(unsigned value) {
    for (unsigned r=ROWS-1;r>0;r--) {
        for (unsigned c=0;c<COLS;c++) {
            if (r==ROWS-1 && rain[r][c]==value) rain[r][c]--;
            if (rain[r-1][c]>=value) {
                rain[r-1][c]=value-1;
                rain[r][c]=value;
            }
        }
    }
}
bool rain_slice(const Slice *p) {
    unsigned v=effect.value;
    if (!v) return solid_slice(p);
    if (p->init) {
        clear_keys();
        for (unsigned r=0;r<ROWS;r++)
            for (unsigned c=0;c<COLS;c++) rain[r][c]=0;
        drop_tick=0;
    }
    unsigned period=255/v,low=3*v/4;
    decay_tick++;
    for (unsigned c=0;c<COLS;c++) {
        for (unsigned r=0;r<ROWS;r++) {
            byte *cell=&rain[r][c];
            if (!drop_tick && !r && rand31()<0x5555555) *cell=v;
            else if (*cell && *cell<v && decay_tick==period) --*cell;
            byte ids[HISTORY];
            if (!key_lights(r,c,ids)) continue;
            if (*cell>low) {
                byte white=(*cell-low)*low/(v-low);
                paint(ids[0],white,v,white);
            } else {
                /* At v=1 the original RV32 division by zero gives all ones. */
                paint(ids[0],0,low?v*(*cell)/low:255,0);
            }
        }
    }
    if (decay_tick==period) decay_tick=0;
    if (++drop_tick>28) {
        drop_tick=0;
        advance_drops(v);
    }
    return false;
}

/* Reactive effects keep the most recent eight hits in parallel arrays. */
void after_change(unsigned row,unsigned col,unsigned pressed) {
    if (!effects_enabled()) return;
    HitHistory *h=&hit_history;
    byte ids[HISTORY];
    unsigned n=pressed?key_lights(row,col,ids):0;
    if (h->count+n>HISTORY) {
        h->count=HISTORY-n;
        for (unsigned i=0;i<h->count;i++) {
            h->x[i]=h->x[i+n];
            h->y[i]=h->y[i+n];
            h->led[i]=h->led[i+n];
            h->age[i][0]=h->age[i+n][0];
            h->age[i][1]=h->age[i+n][1];
        }
    }
    for (unsigned i=0;i<n;i++) {
        unsigned k=h->count++;
        Point where=led_layout.position[ids[i]];
        h->x[k]=where.x;
        h->y[k]=where.y;
        h->led[k]=ids[i];
        h->age[k][0]=h->age[k][1]=0;
    }
}

/* Rendering scheduler. The time of the current frame is latched only once,
 * so all four pages use the same phase and the same reactive hit history. */
enum FrameStage { SNAPSHOT, RENDER, FLUSH, WAIT };
typedef struct {
    Slice slice;
    byte previous_mode,previous_enable;
    enum FrameStage stage;
} Frame;
extern Frame frame;
extern byte settings_pending;
extern uint32_t last_tick,shift_due;
extern HitHistory frame_hits;
extern Pixel trail[OUTPUTS];
extern uint32_t ticks(void),elapsed_ticks(uint32_t);
extern void (*const flush_lights)(void);
extern void update_changed_region(const byte *data,unsigned offset,unsigned size);
extern void read_nv(void *destination,unsigned offset,unsigned size);
extern void (*const configure_lights)(void);
extern unsigned finish_frame(void),finish_page(unsigned first,unsigned end);
extern void copy_bytes(void *dst,const void *src,unsigned size);

static unsigned age_at(const HitHistory *hits,unsigned index) {
    return hits->age[index][0]|(hits->age[index][1]<<8);
}
static void age_hits(uint32_t elapsed) {
    unsigned count=hit_history.count;
    for (unsigned i=0;i<count;i++) {
        unsigned age=age_at(&hit_history,i);
        /* The factory path drops a count on overflow without compacting. */
        if (age>65535u-elapsed) hit_history.count--;
        else {
            age+=elapsed;
            hit_history.age[i][0]=age;
            hit_history.age[i][1]=age>>8;
        }
    }
}

static int magnitude(int x) { return x<0?-x:x; }
static unsigned clamp_byte(unsigned x) { return x>255?255:x; }
static unsigned distance(int x,int y) {
    unsigned square=(uint16_t)(x*x+y*y);
    unsigned lo=0,hi=256;
    while (hi-lo>1) {
        unsigned mid=(lo+hi)/2;
        if (mid*mid>square) hi=mid;
        else lo=mid;
    }
    return lo;
}
static byte phase_for(unsigned rate) {
    return (uint16_t)light_time*rate>>8;
}
static byte direction(byte phase) { return reverse_phase==1 ? ~phase : phase; }
static int sine8(byte phase) {
    int s=pulse(phase)/2;
    return phase&128 ? -s : s;
}

/* Waves and moving bands. A rainbow setting of exactly one
 * animates hue. Monochrome variants modulate brightness instead. */
static uint32_t wave_color(unsigned mode,Point pos) {
    int x=pos.x-112,y=pos.y-32;
    byte h=effect.hue,s=vivid(effect.saturation),v=effect.value;
    byte time=phase_for((effect.speed>>2)+1);
    byte radial_time=phase_for(effect.speed>>1);
    switch (mode) {
        case 1:
            if (rainbow==1) h=time;
            else v=v*time>>8;
            break;
        case 6: case 7: {
            byte sweep=direction(time);
            if (rainbow==1) h=(mode==6?pos.x:pos.y)-sweep;
            else {
                int axis=mode==6?((pos.x*228)>>8)+28:pos.y*4;
                int depth=v-8*magnitude(axis-sweep);
                int scale=depth<0?255:200-(mode==6?2*depth/3:depth/2);
                v=v*scale>>8;
            }
            break;
        }
        case 8: {
            byte phase=distance(x,y)*3/2-direction(radial_time);
            if (rainbow==1) h=phase;
            else if (v) v=phase;
            break;
        }
        case 9:
            h=3*distance(56-magnitude(x),y)+radial_time;
            break;
        case 10:
            if (v) return radial_hsv(pack_hsv(h,s,v),x,y,distance(x,y),radial_time);
            break;
        case 14: {
            byte diagonal=(pos.x+4*pos.y)/2-direction(time);
            if (diagonal>=128) v=0;
            else if (rainbow==1) h=diagonal;
            else v=v*diagonal>>8;
            break;
        }
        case 19: {
            s=effect.saturation;
            byte phase=s-radial_time+3*polar_angle(x,y);
            s=s*phase>>8;
            break;
        }
        case 20: {
            byte rotation=phase_for(effect.speed>>2);
            int projection=(56-magnitude(x))*sine8(rotation+64)+y*sine8(rotation);
            h+=3*projection/128;
            s=effect.saturation;
            break;
        }
    }
    return pack_hsv(h,s,v);
}

static uint32_t reactive_color(unsigned mode,unsigned id) {
    byte h=effect.hue,s=vivid(effect.saturation);
    unsigned rate=clamp_byte(effect.speed+1);
    unsigned intensity=0;
    byte hue_cycle=phase_for(clamp_byte(effect.speed+8)>>4);
    if (mode==12) {
        /* Most recent unexpired press of this exact key. */
        unsigned age=65535/rate;
        for (unsigned i=frame_hits.count;i>0;i--) {
            unsigned candidate=age_at(&frame_hits,i-1);
            if (frame_hits.led[i-1]==id && candidate<age) {
                age=candidate;
                break;
            }
        }
        intensity=255-(rate*age>>8);
        if (rainbow==1) h=hue_cycle;
    } else if (frame_hits.count) {
        /* Both ripple effects use just the last hit in the frame snapshot. */
        unsigned index=frame_hits.count-1;
        Point pos=led_layout.position[id];
        int d=distance(pos.x-frame_hits.x[index],pos.y-frame_hits.y[index]);
        int age=age_at(&frame_hits,index)*rate>>8;
        unsigned progress=clamp_byte((uint16_t)(mode==11?age-d:age+5*d));
        intensity=255-progress;
        if (rainbow==1) h=mode==11?h+progress:hue_cycle;
    }
    return pack_hsv(h,s,effect.value*intensity>>8);
}

static Pixel random_light(void) {
    if (random_byte()&2) return (Pixel){0,0,0};
    byte h=random_byte();
    byte s=(random_byte()>>1)+127;
    uint32_t rgb=quick_grb(pack_hsv(h,s,effect.value));
    return (Pixel){rgb,rgb>>8,rgb>>16};
}

static bool trail_slice(const Slice *p) {
    if (!effect.value) return solid_slice(p);
    if (light_time<shift_due) return false;
    if (p->init) {
        clear_keys();
        for (unsigned i=0;i<OUTPUTS;i++) trail[i]=random_light();
    }
    for (unsigned i=first(p);i<limit(p) && i<KEYS;i++) {
        if (eligible(p,i)) paint(i,trail[i].r,trail[i].g,trail[i].b);
    }
    if (more(p)) return true;
    for (unsigned i=1;i<KEYS;i++) {
        trail[i-1].r=trail[i].r;
        trail[i-1].g=trail[i].g;
        trail[i-1].b=trail[i].b;
    }
    trail[KEYS-1]=random_light();
    shift_due=light_time+3000/(clamp_byte(effect.speed+16)>>4);
    return false;
}

static bool render_page(unsigned mode,const Slice *p) {
    switch (mode) {
        case 0:
            if (p->init) fill_lights(0,0,0);
            return false;
        case 2:return gradient_slice(p);
        case 3:return solid_slice(p);
        case 4:return breathe_slice(p);
        case 5:return sparkle_slice(p);
        case 15:return rain_slice(p);
        case 16:return trail_slice(p);
        case 17:return flag2_slice(p);
        case 18:return flag1_slice(p);
        case 21:return custom_slice(p);
        case 22:return group_slice(p);
        default:
            if (mode>22) return false;
    }
    for (unsigned i=first(p);i<limit(p) && i<KEYS;i++) {
        if (!eligible(p,i)) continue;
        uint32_t hsv=mode>=11 && mode<=13?reactive_color(mode,i):wave_color(mode,led_layout.position[i]);
        paint_grb(i,quick_grb(hsv));
    }
    return more(p);
}

void light_tick(void) {
    unsigned elapsed=elapsed_ticks(last_tick);
    last_tick=ticks();
    age_hits(elapsed);
    unsigned enable=lighting_settings.mode&3;
    unsigned mode=enable?lighting_settings.mode>>2:0;
    Slice *p=&frame.slice;
    switch (frame.stage) {
        case SNAPSHOT:
            p->page=0;
            frame.stage=RENDER;
            light_time=last_tick;
            copy_bytes(&frame_hits,&hit_history,sizeof frame_hits);
            break;
        case RENDER: {
            p->init=frame.previous_mode!=mode || frame.previous_enable!=enable;
            if (p->mask!=lighting_settings.mask) {
                p->mask=lighting_settings.mask;
                fill_lights(0,0,0);
            }
            unsigned start=first(p),end=limit(p);
            bool pending=render_page(mode,p);
            p->page++;
            if (!pending) {
                frame.stage=FLUSH;
                if (!mode) {
                    if (!p->init) frame.stage=WAIT;
                    return;
                }
                finish_frame();
            }
            finish_page(start,end<KEYS?end:KEYS);
            break;
        }
        case FLUSH:
            frame.previous_enable=enable;
            frame.previous_mode=mode;
            flush_lights();
            frame.stage=WAIT;
            break;
        case WAIT:
            if (settings_pending) {
                update_changed_region((const byte *)&lighting_settings,24,sizeof lighting_settings);
                settings_pending=0;
            }
            if (elapsed_ticks(light_time)>=16) frame.stage=SNAPSHOT;
            break;
    }
}

/* Host controls. Changing the mode starts a fresh render cycle. Color
 * changes alone leave the current page selected. */
static __attribute__((noinline)) void apply_effect(unsigned mode) {
    if (!(lighting_settings.mode&3)) return;
    mode=mode<1?1:mode>22?22:mode;
    lighting_settings.mode=(lighting_settings.mode&3)|(mode<<2);
    settings_pending|=1;
    frame.stage=SNAPSHOT;
}
void select_effect(unsigned mode) { apply_effect(mode); }
void next_effect(void) {
    unsigned mode=lighting_settings.mode>>2;
    select_effect(mode>=22?1:mode+1);
}
void previous_effect(void) {
    unsigned mode=lighting_settings.mode>>2;
    select_effect(mode<=1?22:mode-1);
}

static __attribute__((noinline)) void apply_hsv(byte hue,byte saturation,unsigned value) {
    if (!(lighting_settings.mode&3)) return;
    effect.hue=hue;
    effect.saturation=saturation;
    effect.value=value>200?200:value;
    settings_pending|=1;
}
void select_hsv(byte hue,byte saturation,unsigned value) { apply_hsv(hue,saturation,value); }
void hue_up(void) {
    select_hsv(effect.hue+10,effect.saturation,effect.value);
}
void hue_down(void) {
    select_hsv(effect.hue-10,effect.saturation,effect.value);
}
void saturation_up(void) {
    select_hsv(effect.hue,clamp_byte(effect.saturation+8),effect.value);
}
void saturation_down(void) {
    select_hsv(effect.hue,effect.saturation<8?0:effect.saturation-8,effect.value);
}
void brightness_up(void) {
    select_hsv(effect.hue,effect.saturation,effect.value+50);
}
void brightness_down(void) {
    select_hsv(effect.hue,effect.saturation,effect.value<50?0:effect.value-50);
}

extern uint32_t grb_to_hsv(uint32_t pixel),hsv_to_grb(uint32_t hsv);
static void from_rgb(const byte rgb[3],Effect *out) {
    uint32_t hsv=grb_to_hsv(grb(rgb[0],rgb[1],rgb[2]));
    out->hue=hsv;
    out->saturation=hsv>>8;
    out->value=hsv>>16;
}
void load_rgb(const byte rgb[3]) {
    from_rgb(rgb,&effect);
}
void read_rgb(byte rgb[3]) {
    uint32_t color=hsv_to_grb(pack_hsv(effect.hue,effect.saturation,effect.value));
    rgb[0]=color>>8;
    rgb[1]=color;
    rgb[2]=color>>16;
}
void update_rgb(const byte rgb[3],byte *settings) {
    from_rgb(rgb,(Effect *)(settings+1));
}

static __attribute__((noinline)) void reset_hits(HitHistory *hits) {
    hits->count=0;
    for (unsigned index=0;index<HISTORY;index++) {
        hits->age[index][0]=255;
        hits->age[index][1]=255;
    }
}

static __attribute__((noinline)) void load_lighting_settings(void) {
    settings_pending=1;
    read_nv(&lighting_settings,24,sizeof lighting_settings);
    settings_pending=0;
    if (!(lighting_settings.mode>>2)) {
        lighting_settings.mode=(6<<2)|1;
        effect=(Effect){170,255,100,127};
        lighting_settings.mask=255;
        update_changed_region((const byte *)&lighting_settings,24,sizeof lighting_settings);
        settings_pending=0;
    }
}

void initialize_lighting(void) {
    configure_lights();
    reset_hits(&frame_hits);
    reset_hits(&hit_history);
    load_lighting_settings();
}
