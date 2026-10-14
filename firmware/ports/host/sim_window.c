// Interactive simulator: the device screen in a window, with the four
// physical buttons drawn underneath.
//
// Usage: sim-window [W H] [--scale N]
// Keys:  Left/A  Right/D  Reject: X/Backspace  Approve: Enter/Space/O  Quit: Esc/Q
// Clicking the drawn buttons works too.
#include <SDL3/SDL.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "app.h"
#include "buttons.h"
#include "hw/hw.h"
#include "sim.h"

#define STRIP 56  // height of the button strip under the screen

static SDL_Window *win;
static SDL_Renderer *ren;
static SDL_Texture *tex;
static bool quit;
static uint64_t last_present;
static int mouse_btn = -1;

static const char *labels[BTN__COUNT] = {"<", ">", "X", "OK"};

uint32_t sim_now(void) { return (uint32_t)SDL_GetTicks(); }

static SDL_FRect strip_rect(int i)
{
    float w = sim_w / (float)BTN__COUNT;
    return (SDL_FRect){i * w + 4, sim_h + 8, w - 8, STRIP - 16};
}

static void pump(void)
{
    SDL_Event e;
    while (SDL_PollEvent(&e)) {
        if (e.type == SDL_EVENT_QUIT)
            quit = true;
        else if (e.type == SDL_EVENT_KEY_DOWN && (e.key.key == SDLK_ESCAPE || e.key.key == SDLK_Q))
            quit = true;
        else if (e.type == SDL_EVENT_MOUSE_BUTTON_DOWN || e.type == SDL_EVENT_MOUSE_BUTTON_UP) {
            mouse_btn = -1;
            if (e.type == SDL_EVENT_MOUSE_BUTTON_DOWN) {
                SDL_ConvertEventToRenderCoordinates(ren, &e);
                SDL_FPoint p = {e.button.x, e.button.y};
                for (int i = 0; i < BTN__COUNT; i++) {
                    SDL_FRect r = strip_rect(i);
                    if (SDL_PointInRectFloat(&p, &r))
                        mouse_btn = i;
                }
            }
        }
    }
    const bool *k = SDL_GetKeyboardState(NULL);
    uint8_t m = 0;
    if (k[SDL_SCANCODE_LEFT] || k[SDL_SCANCODE_A])
        m |= BTN_MASK(BTN_LEFT);
    if (k[SDL_SCANCODE_RIGHT] || k[SDL_SCANCODE_D])
        m |= BTN_MASK(BTN_RIGHT);
    if (k[SDL_SCANCODE_X] || k[SDL_SCANCODE_BACKSPACE])
        m |= BTN_MASK(BTN_REJECT);
    if (k[SDL_SCANCODE_RETURN] || k[SDL_SCANCODE_SPACE] || k[SDL_SCANCODE_O])
        m |= BTN_MASK(BTN_APPROVE);
    if (mouse_btn >= 0)
        m |= BTN_MASK(mouse_btn);
    sim_buttons = m;
}

static void present(void)
{
    last_present = SDL_GetTicks();
    SDL_UpdateTexture(tex, NULL, sim_fb, sim_w * sizeof(*sim_fb));
    SDL_SetRenderDrawColor(ren, 24, 24, 28, 255);
    SDL_RenderClear(ren);
    SDL_RenderTexture(ren, tex, NULL, &(SDL_FRect){0, 0, sim_w, sim_h});
    for (int i = 0; i < BTN__COUNT; i++) {
        SDL_FRect r = strip_rect(i);
        bool held = sim_buttons & BTN_MASK(i);
        SDL_SetRenderDrawColor(ren, held ? 40 : 70, held ? 180 : 70, held ? 90 : 78, 255);
        SDL_RenderFillRect(ren, &r);
        SDL_SetRenderDrawColor(ren, 230, 230, 230, 255);
        SDL_RenderDebugText(ren, r.x + (r.w - 8 * strlen(labels[i])) / 2, r.y + (r.h - 8) / 2, labels[i]);
    }
    SDL_RenderPresent(ren);
}

// The app blocks in hw_delay_ms (e.g. the approve/reject flash); keep the
// window alive meanwhile.
void sim_sleep(uint32_t ms)
{
    uint64_t end = SDL_GetTicks() + ms;
    present();
    while (!quit && SDL_GetTicks() < end) {
        pump();
        SDL_Delay(5);
    }
}

int main(int argc, char **argv)
{
    int scale = 2;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--scale") && i + 1 < argc)
            scale = atoi(argv[++i]);
        else if (i + 1 < argc)
            sim_w = atoi(argv[i]), sim_h = atoi(argv[++i]);
    }
    if (scale < 1)
        scale = 1;

    if (!SDL_Init(SDL_INIT_VIDEO)) {
        fprintf(stderr, "SDL_Init: %s\n", SDL_GetError());
        return 1;
    }
    if (!SDL_CreateWindowAndRenderer("clearsign sim", sim_w * scale, (sim_h + STRIP) * scale, SDL_WINDOW_RESIZABLE,
                                     &win, &ren)) {
        fprintf(stderr, "SDL window: %s\n", SDL_GetError());
        return 1;
    }
    SDL_SetRenderLogicalPresentation(ren, sim_w, sim_h + STRIP, SDL_LOGICAL_PRESENTATION_INTEGER_SCALE);
    tex = SDL_CreateTexture(ren, SDL_PIXELFORMAT_RGB565, SDL_TEXTUREACCESS_STREAMING, sim_w, sim_h);
    SDL_SetTextureScaleMode(tex, SDL_SCALEMODE_NEAREST);

    sim_rng_state = (uint32_t)time(NULL) | 1;
    hw_init();
    app_init();
    while (!quit) {
        pump();
        app_tick();
        if (SDL_GetTicks() - last_present >= 16)
            present();
        SDL_Delay(5);
    }
    SDL_Quit();
    return 0;
}
