#include <3ds.h>
#include <stdio.h>
#include <string.h>
#include "telegram_client.h"
#include "mtproto_handshake.h"

typedef enum
{
    LOGIN_PHONE = 0,
    LOGIN_CODE,
    LOGIN_PASSWORD
} login_screen_t;

static char phone_number[40] = "";
static char login_code[24] = "";
static char two_step_password[64] = "";

static void edit_text(const char *hint, char *buffer, size_t size, bool password)
{
    SwkbdState swkbd;
    swkbdInit(&swkbd, password ? SWKBD_TYPE_QWERTY : SWKBD_TYPE_NORMAL, 2, -1);
    swkbdSetHintText(&swkbd, hint);
    swkbdSetButton(&swkbd, SWKBD_BUTTON_LEFT, "Annuler", false);
    swkbdSetButton(&swkbd, SWKBD_BUTTON_RIGHT, "Valider", true);
    swkbdInputText(&swkbd, buffer, size);
}

static void draw_login(login_screen_t screen, const char *notice)
{
    consoleClear();
    printf("\x1b[1;34mTELEGRAM 2DS\x1b[0m\n");
    printf("--------------------------------\n\n");

    if (screen == LOGIN_PHONE)
    {
        printf("CONNEXION A TELEGRAM\n\n");
        printf("Entre ton numero au format international.\n\n");
        printf("Numero : %s\n\n", phone_number[0] ? phone_number : "(non renseigne)");
        printf("[A] Saisir le numero\n");
        printf("[X] Continuer\n");
    }
    else if (screen == LOGIN_CODE)
    {
        printf("VERIFICATION\n\n");
        printf("Code de connexion Telegram :\n\n");
        printf("Code : %s\n\n", login_code[0] ? "******" : "(non renseigne)");
        printf("[A] Saisir le code\n");
        printf("[X] Continuer\n");
        printf("[B] Retour\n");
    }
    else
    {
        printf("MOT DE PASSE EN DEUX ETAPES\n\n");
        printf("Si Telegram le demande, saisis ton mot de passe.\n\n");
        printf("Mot de passe : %s\n\n", two_step_password[0] ? "********" : "(non renseigne)");
        printf("[A] Saisir le mot de passe\n");
        printf("[X] Terminer\n");
        printf("[B] Retour\n");
    }

    printf("\n--------------------------------\n");
    printf("%s\n", notice ? notice : "");
    printf("\nSTART : quitter\n");
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    gfxInitDefault();
    consoleInit(GFX_TOP, NULL);
    consoleInit(GFX_BOTTOM, NULL);

    tg_client_init();

    login_screen_t screen = LOGIN_PHONE;
    char notice[100] = "Interface de connexion (prototype)";
    mtproto_res_pq_t last_res_pq;
    bool running = true;

    while (aptMainLoop() && running)
    {
        hidScanInput();
        u32 keys = hidKeysDown();

        draw_login(screen, notice);
        gfxFlushBuffers();
        gfxSwapBuffers();
        gspWaitForVBlank();

        if (keys & KEY_START)
            running = false;

        if (screen == LOGIN_PHONE)
        {
            if (keys & KEY_Y)
            {
                mtproto_req_pq_multi(notice, sizeof(notice), &last_res_pq);
            }
            if (keys & KEY_A)
                edit_text("Numero +33123456789", phone_number, sizeof(phone_number), false);
            if (keys & KEY_X)
            {
                if (phone_number[0])
                {
                    screen = LOGIN_CODE;
                    strcpy(notice, "Etape suivante : code Telegram (non envoye).");
                }
                else
                    strcpy(notice, "Saisis d'abord ton numero.");
            }
        }
        else if (screen == LOGIN_CODE)
        {
            if (keys & KEY_A)
                edit_text("Code Telegram", login_code, sizeof(login_code), false);
            if (keys & KEY_X)
            {
                if (login_code[0])
                {
                    screen = LOGIN_PASSWORD;
                    strcpy(notice, "Le code sera verifie quand MTProto sera pret.");
                }
                else
                    strcpy(notice, "Saisis le code recu dans Telegram.");
            }
            if (keys & KEY_B)
                screen = LOGIN_PHONE;
        }
        else
        {
            if (keys & KEY_A)
                edit_text("Mot de passe en deux etapes", two_step_password, sizeof(two_step_password), true);
            if (keys & KEY_X)
                strcpy(notice, "Interface prete ; authentification MTProto a implementer.");
            if (keys & KEY_B)
                screen = LOGIN_CODE;
        }
    }

    tg_client_shutdown();
    gfxExit();
    return 0;
}
