#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AirDP - banniere ASCII animee pour un outil en ligne de commande.

Le texte "AirDP" (vert clair) est traverse par des vagues de vent paralleles
(bleu clair / blanc) qui filent de droite a gauche et emportent des feuilles
d'automne marron. L'animation dure quelques secondes sur place, puis la
banniere reste affichee et l'outil peut ecrire en dessous.

Aucune dependance : Python 3 standard uniquement.

En ligne de commande :
    python3 airdp.py                 # banniere animee (2,5 s) puis figee
    python3 airdp.py --duree 4       # animation plus longue
    python3 airdp.py --static        # banniere fixe, sans animation
    python3 airdp.py --plein-ecran   # grande animation plein terminal (q pour quitter)

Depuis un outil Python :
    from airdp import afficher_banniere
    afficher_banniere()              # ou afficher_banniere(anime=False)
"""
import math
import os
import random
import select
import shutil
import sys
import time

FPS = 20
BANNER_HEIGHT = 10
BANNER_MAX_WIDTH = 96

SUBTITLE = "by Whackermelon"
SUBTITLE_COLOR = (180, 180, 200)

# --------------------------------------------------------------------------
# Couleurs
# --------------------------------------------------------------------------
GREEN_TOP = (190, 255, 170)
GREEN_BOT = (120, 235, 120)
GREEN_SHADOW = (70, 175, 95)
LIGHT_BLUE = (125, 200, 255)
WHITE = (255, 255, 255)

# Palettes de feuilles : (contour / nervures, remplissage clair, remplissage fonce)
LEAF_PALETTES = [
    ((150, 90, 45), (188, 122, 66), (168, 104, 54)),    # marron
    ((165, 85, 35), (205, 122, 58), (185, 104, 46)),    # marron roux
    ((155, 110, 60), (212, 162, 102), (192, 142, 86)),  # noisette
    ((132, 80, 44), (168, 108, 64), (150, 94, 54)),     # chocolat
]
LEAF_BACK = (215, 185, 145)   # le revers d'une feuille est plus pale

TRUECOLOR = os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit")


def mix(a, b, t):
    t = 0.0 if t < 0 else 1.0 if t > 1 else t
    return (round(a[0] + (b[0] - a[0]) * t),
            round(a[1] + (b[1] - a[1]) * t),
            round(a[2] + (b[2] - a[2]) * t))


def scale(c, k):
    return (round(c[0] * k), round(c[1] * k), round(c[2] * k))


_CUBE = [0, 95, 135, 175, 215, 255]


def rgb_to_256(c):
    """Repli pour les terminaux sans truecolor."""
    idx = [min(range(6), key=lambda i: abs(_CUBE[i] - v)) for v in c]
    cube = 16 + 36 * idx[0] + 6 * idx[1] + idx[2]
    cc = [_CUBE[i] for i in idx]
    gray = max(0, min(23, round((sum(c) / 3 - 8) / 10)))
    gv = 8 + gray * 10
    d_cube = sum((a - b) ** 2 for a, b in zip(c, cc))
    d_gray = sum((a - gv) ** 2 for a in c)
    return cube if d_cube <= d_gray else 232 + gray


def sgr(c):
    if c is None:
        return "\033[0m"
    if TRUECOLOR:
        return "\033[38;2;%d;%d;%dm" % c
    return "\033[38;5;%dm" % rgb_to_256(c)


# --------------------------------------------------------------------------
# Texte AirDP (style "ANSI Shadow", i et r minuscules dessines a la main)
# --------------------------------------------------------------------------
GLYPHS = {
    "A": [" █████╗ ", "██╔══██╗", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"],
    "i": ["██╗", "╚═╝", "██╗", "██║", "██║", "╚═╝"],
    "r": ["        ", "        ", "██████╗ ", "██╔══██╗", "██║  ╚═╝", "╚═╝     "],
    "D": ["██████╗ ", "██╔══██╗", "██║  ██║", "██║  ██║", "██████╔╝", "╚═════╝ "],
    "P": ["██████╗ ", "██╔══██╗", "██████╔╝", "██╔═══╝ ", "██║     ", "╚═╝     "],
}


def banner(text):
    rows = [""] * 6
    for n, ch in enumerate(text):
        for i in range(6):
            rows[i] += ("" if n == 0 else " ") + GLYPHS[ch][i]
    return rows


TEXT = banner("AirDP")
TEXT_W = len(TEXT[0])

# --------------------------------------------------------------------------
# Feuilles d'automne en ASCII  (':' = interieur de la feuille)
# Pour chaque espece : vue de face, vue de trois-quarts, vue de profil.
# --------------------------------------------------------------------------
# Petites feuilles (6 lignes) pour la banniere
SMALL_EDGE = ["  .  ", "  |  ", "  )  ", "  (  ", "  |  ", "  |  "]
SMALL_SPECIES = {
    "erable": [
        ["     ,     ",
         "  ,_/:\\_,  ",
         "  \\::|::/  ",
         "<::\\:|:/::>",
         " `-.\\|/.-' ",
         "     |     "],
        ["   ,   ",
         " ,/:\\, ",
         " \\:|:/ ",
         "<:\\|/:>",
         " `.|.' ",
         "   |   "],
        SMALL_EDGE,
    ],
    "chene": [
        ["   .-.   ",
         "  (:|:)  ",
         " (:\\|/:) ",
         "  >:|:<  ",
         " (:\\|/:) ",
         "  `-|-'  "],
        ["  .-.  ",
         "  (|)  ",
         " (\\|/) ",
         "  >|<  ",
         " (\\|/) ",
         "  `|'  "],
        SMALL_EDGE,
    ],
    "hetre": [
        ["    .    ",
         "   /:\\   ",
         "  /:|:\\  ",
         " (:\\|/:) ",
         "  \\:|:/  ",
         "   `|'   "],
        ["   .   ",
         "  /:\\  ",
         "  /|\\  ",
         " (\\|/) ",
         "  \\|/  ",
         "   |   "],
        SMALL_EDGE,
    ],
}

# Grandes feuilles (10 lignes) pour le mode plein ecran
BIG_EDGE = ["  .  ", "  |  ", "  |  ", "  )  ", "  |  ",
            "  (  ", "  |  ", "  |  ", "  |  ", "  |  "]
BIG_SPECIES = {
    "erable": [
        ["          ,          ",
         "         /:\\         ",
         "    ,   /:|:\\   ,    ",
         "    |\\_/::|::\\_/|    ",
         " ,__|:::::|:::::|__, ",
         "  \\::::\\::|::/::::/  ",
         "   >::::\\:|:/::::<   ",
         "  /__.--'\\|/`--.__\\  ",
         "          |          ",
         "          |          "],
        ["      ,      ",
         "     /:\\     ",
         "  ,  /|\\  ,  ",
         "  |\\/:|:\\/|  ",
         ",_|:::|:::|_,",
         " \\::\\:|:/::/ ",
         "  >::\\|/::<  ",
         " /_.-'|`-._\\ ",
         "      |      ",
         "      |      "],
        BIG_EDGE,
    ],
    "chene": [
        ["     .-.     ",
         "   ,-'|`-.   ",
         "  (:::|:::)  ",
         " (::\\:|:/::) ",
         "  >:::|:::<  ",
         " (::\\:|:/::) ",
         "  >:::|:::<  ",
         "   \\::|::/   ",
         "    `-|-'    ",
         "      |      "],
        ["   .-.   ",
         "  ,'|`.  ",
         "  (:|:)  ",
         " (:\\|/:) ",
         "  >:|:<  ",
         " (:\\|/:) ",
         "  >:|:<  ",
         "   \\|/   ",
         "    |    ",
         "    |    "],
        BIG_EDGE,
    ],
    "hetre": [
        ["      .      ",
         "     /:\\     ",
         "    /:|:\\    ",
         "   /:\\|/:\\   ",
         "  /:::|:::\\  ",
         " (:::\\|/:::) ",
         "  \\:::|:::/  ",
         "   \\:\\|/:/   ",
         "    `-|-'    ",
         "      |      "],
        ["    .    ",
         "   /:\\   ",
         "  /:|:\\  ",
         "  /\\|/\\  ",
         " /::|::\\ ",
         " (:\\|/:) ",
         " \\::|::/ ",
         "  \\:|:/  ",
         "   `|'   ",
         "    |    "],
        BIG_EDGE,
    ],
}

MIRROR = str.maketrans("/\\()<>`'", "\\/)(><'`")
FILL_CHAR = "%"


def compile_sprite(lines, mirror=False):
    """-> liste de (ligne, colonne relative au centre, caractere, est_interieur)."""
    w = max(len(l) for l in lines)
    cells = []
    for r, line in enumerate(lines):
        line = line.ljust(w)
        if mirror:
            line = line[::-1].translate(MIRROR)
        for c, ch in enumerate(line):
            if ch == " ":
                continue
            fill = ch == ":"
            cells.append((r, c - w // 2, FILL_CHAR if fill else ch, fill))
    return cells


def compile_species(species):
    return {name: [[compile_sprite(f, m) for f in frames] for m in (False, True)]
            for name, frames in species.items()}


SMALL_SPRITES = compile_species(SMALL_SPECIES)
BIG_SPRITES = compile_species(BIG_SPECIES)


# --------------------------------------------------------------------------
# Toile
# --------------------------------------------------------------------------
class Canvas:
    def __init__(self, w, h):
        self.w, self.h = w, h
        self.ch = [[" "] * w for _ in range(h)]
        self.col = [[None] * w for _ in range(h)]
        self.solid = [[False] * w for _ in range(h)]

    def put(self, r, c, ch, color, solid=False, airy=False):
        if 0 <= r < self.h and 0 <= c < self.w:
            if airy and self.solid[r][c]:
                return
            self.ch[r][c] = ch
            self.col[r][c] = color
            if solid:
                self.solid[r][c] = True

    def render(self, color=True, newline="\n"):
        out = []
        for r in range(self.h):
            parts, cur = [], "start"
            for c in range(self.w):
                col = self.col[r][c]
                if color and col != cur:
                    parts.append(sgr(col))
                    cur = col
                parts.append(self.ch[r][c])
            if color:
                parts.append("\033[0m")
            out.append("".join(parts))
        return newline.join(out)


def wave_char(d):
    # d : position verticale dans la case (-0.5 = en haut, +0.5 = en bas)
    if d < -0.3:
        return "'"
    if d < -0.1:
        return "~"
    if d < 0.1:
        return "-"
    if d < 0.3:
        return "."
    return "_"


# --------------------------------------------------------------------------
# Vent : faisceaux de vagues paralleles qui filent vers la gauche
# --------------------------------------------------------------------------
WAVE_AMP = 1.2          # => cretes en '~~' et creux en '..'
WAVE_LEN = 26.0         # longueur d'onde commune : toutes les lignes sont paralleles
WAVE_SPEED = 1.1        # vitesse de defilement de l'ondulation (colonnes / image)
LINE_GAP = 3            # ecart entre deux lignes (toutes espacees de 3 rangs)
LANE_PITCH = 9          # hauteur d'un couloir de vent (3 lignes)


class WindBand:
    """Faisceau de 2 ou 3 vagues paralleles qui file vers la gauche."""

    def __init__(self, scene, base_y, x):
        rnd, W = scene.rnd, scene.w
        self.front = rnd.random() < 0.35
        self.n = rnd.choice([2, 3, 3])
        self.lane = base_y
        self.y = base_y + (LINE_GAP if self.n == 2 and rnd.random() < 0.5 else 0)
        lo, hi = (0.35, 0.8) if scene.compact else (0.25, 0.65)
        self.length = rnd.randint(int(W * lo), int(W * hi))
        self.speed = rnd.uniform(0.9, 1.5) * (1.3 if self.front else 1.0)
        self.tone = rnd.uniform(0, 2 * math.pi)
        self.offs = [rnd.randint(0, 12) for _ in range(self.n)]
        self.lens = [self.length - rnd.randint(0, 18) for _ in range(self.n)]
        self.x = x

    def right(self):
        return self.x + max(o + l for o, l in zip(self.offs, self.lens))

    def step(self, gust):
        self.x -= self.speed * gust

    def draw(self, cv, t, shift):
        dim = 1.0 if self.front else 0.78
        tail = 14
        holes = {1, 4, 6, 8, 9, 11, 12, 13}
        for k in range(self.n):
            x0 = self.x + self.offs[k]
            n = self.lens[k]
            base_y = self.y + k * LINE_GAP
            whiteness = 0.55 if k % 2 == 0 else 0.0
            for c in range(max(0, math.ceil(x0)), min(cv.w, int(x0 + n) + 1)):
                from_end = n - (c - x0)
                if from_end < tail and int(tail - from_end) in holes:
                    continue
                y = base_y + WAVE_AMP * math.sin(2 * math.pi * (c + shift) / WAVE_LEN)
                r = math.floor(y + 0.5)
                s = 0.5 + 0.5 * math.sin(c / 7.0 - t * 0.25 + self.tone)
                col = mix(LIGHT_BLUE, WHITE, whiteness + 0.45 * round(s * 5) / 5)
                fade = 1.0 if from_end > tail else 0.55 + 0.45 * from_end / tail
                cv.put(r, c, wave_char(y - r), scale(col, dim * fade), airy=True)


# --------------------------------------------------------------------------
# Feuilles qui tourbillonnent
# --------------------------------------------------------------------------
class Leaf:
    _ids = 0

    def __init__(self, scene, front, initial):
        rnd, W, H = scene.rnd, scene.w, scene.h
        Leaf._ids += 1
        self.id = Leaf._ids
        self.front = front
        self.sprites = scene.sprites
        self.kind = rnd.choice(list(self.sprites))
        self.pal = rnd.choice(LEAF_PALETTES)
        self.vx = rnd.uniform(0.45, 0.95) * (1.25 if front else 1.0)
        self.omega = rnd.uniform(0.05, 0.11)
        self.phi = rnd.uniform(0, 2 * math.pi)
        self.theta = rnd.uniform(0, 2 * math.pi)
        self.spin = rnd.choice([-1, 1]) * rnd.uniform(0.04, 0.10)
        self.ymax = max(0, H - scene.leaf_h)
        if scene.compact:                       # banniere : la feuille reste entiere
            self.amp = rnd.uniform(0.5, 1.5)
            self.drift = 0.0
        else:
            self.amp = rnd.uniform(1.0, 2.8)
            self.drift = rnd.uniform(-0.02, 0.03)
        self.clamp = scene.compact
        self.y0 = rnd.uniform(0, max(1, self.ymax))
        self.x = rnd.uniform(0, W) if initial else W + rnd.uniform(10, W * 0.6)

    def alive(self, h):
        return self.x > -14 and -12 < self.y0 < h + 2

    def step(self, gust):
        self.x -= self.vx * gust
        self.y0 += self.drift
        self.theta += self.spin * gust

    def draw(self, cv, t):
        c = math.cos(self.theta)
        frame = 0 if abs(c) > 0.7 else 1 if abs(c) > 0.2 else 2
        back = c < 0
        cells = self.sprites[self.kind][1 if back else 0][frame]
        line, light, dark = self.pal
        if back:
            light, dark = mix(light, LEAF_BACK, 0.3), mix(dark, LEAF_BACK, 0.3)
        k = 1.0 if self.front else 0.9
        top = int(round(self.y0 + self.amp * math.sin(self.omega * t + self.phi)))
        if self.clamp:
            top = max(0, min(self.ymax, top))
        cx = int(round(self.x))
        for dr, dc, ch, fill in cells:
            if fill:
                h = (self.id * 7919 + dr * 31 + dc * 17) % 5
                col = light if h < 3 else dark
            else:
                col = line
            cv.put(top + dr, cx + dc, ch, scale(col, k), solid=True)


class Dust:
    def __init__(self, scene, initial):
        rnd = scene.rnd
        self.x = rnd.uniform(0, scene.w) if initial else scene.w + rnd.uniform(0, 20)
        self.y = rnd.randint(0, scene.h - 1)
        self.v = rnd.uniform(1.5, 3.0)
        self.ch = rnd.choice("··.'")

    def draw(self, cv, t):
        cv.put(self.y, int(self.x), self.ch, mix(LIGHT_BLUE, WHITE, 0.6))


# --------------------------------------------------------------------------
# Scene
# --------------------------------------------------------------------------
class Scene:
    def __init__(self, w, h, seed=None, compact=False):
        self.w, self.h = w, h
        self.compact = compact
        self.sprites = SMALL_SPRITES if compact else BIG_SPRITES
        self.leaf_h = 6 if compact else 10
        self.rnd = random.Random(seed)
        self.respawn = True
        self.band_gap = 0.15 if compact else 0.3
        area = w * h
        n_lanes = max(1, (h - 1) // LANE_PITCH)
        top = (h - n_lanes * LANE_PITCH) // 2 + 1
        self.lanes = [top + i * LANE_PITCH for i in range(n_lanes)]
        self.bands = []
        for y in self.lanes:                     # remplit la scene des le depart
            x = -self.rnd.uniform(0, w * 0.4)
            while x < w:
                band = WindBand(self, y, x)
                self.bands.append(band)
                x = band.right() + self.rnd.uniform(3, w * self.band_gap)
        nl = max(3, w // 30) if compact else max(4, area // 650)
        self.leaves = []
        for i in range(nl):
            lf = Leaf(self, i % 5 in (1, 3), True)
            lf.x = (i + self.rnd.uniform(0.2, 0.8)) * w / nl
            lf.y0 = lf.ymax * ((i * 0.618) % 1.0)
            self.leaves.append(lf)
        self.dust = [Dust(self, True) for _ in range(area // 220)]
        self.tx = (w - TEXT_W) // 2
        self.ty = (h - 6) // 2

    def leaves_beside_text(self):
        """Pour l'image fixe : feuilles de face, a gauche et a droite du texte."""
        rnd, step = self.rnd, 14
        slots = list(range(7, self.tx - 6, step))
        slots += list(range(self.w - 7, self.tx + TEXT_W + 6, -step))
        rnd.shuffle(slots)
        self.leaves = self.leaves[:len(slots)]
        kinds = list(self.sprites)
        rnd.shuffle(kinds)
        for i, lf in enumerate(self.leaves):        # une espece differente chacune
            lf.kind = kinds[i % len(kinds)]
        for lf, x in zip(self.leaves, slots):
            lf.x = x + rnd.uniform(-1, 1)
            lf.theta = rnd.choice([0.0, math.pi]) + rnd.uniform(-0.6, 0.6)

    def choreograph(self, frames):
        """Banniere animee : les feuilles arrivent par la droite et terminent
        leur course de face, rangees autour du texte, a la derniere image."""
        g = sum(self.gust(t) for t in range(frames))
        self.leaves_beside_text()
        for lf in self.leaves:
            lf.x += lf.vx * g
            lf.theta -= lf.spin * g
        for i in range(2):          # deux feuilles qui ne font que passer
            lf = Leaf(self, i == 0, True)
            lf.x = self.rnd.uniform(0.4, 1.0) * lf.vx * g - 16
            self.leaves.append(lf)
        self.respawn = False

    def gust(self, t):
        return 1.0 + 0.30 * math.sin(t / 45.0) + 0.15 * math.sin(t / 17.0 + 1.0)

    def update(self, t):
        g = self.gust(t)
        for b in self.bands:
            b.step(g)
        self.bands = [b for b in self.bands if b.right() > 0]
        for y in self.lanes:                     # relance du vent par la droite
            last = max((b.right() for b in self.bands if b.lane == y), default=-1)
            if last < self.w - self.rnd.uniform(3, self.w * self.band_gap):
                self.bands.append(WindBand(self, y, self.w + self.rnd.uniform(0, 6)))
        for i, lf in enumerate(self.leaves):
            lf.step(g)
            if self.respawn and not lf.alive(self.h):
                self.leaves[i] = Leaf(self, lf.front, False)
        for i, d in enumerate(self.dust):
            d.x -= d.v * g
            if d.x < 0:
                self.dust[i] = Dust(self, False)

    def draw_text(self, cv, opaque=False):
        if opaque:      # image finale : le texte est un bloc net devant le vent
            for r in range(self.ty, self.ty + 6):
                for c in range(self.tx - 1, self.tx + TEXT_W + 1):
                    cv.put(r, c, " ", None, solid=True)
        for i, line in enumerate(TEXT):
            g = mix(GREEN_TOP, GREEN_BOT, i / 5)
            for j, ch in enumerate(line):
                if ch != " ":
                    cv.put(self.ty + i, self.tx + j, ch, g if ch == "█" else GREEN_SHADOW)
        # subtitle centré sous le texte
        sub_x = self.tx + (TEXT_W - len(SUBTITLE)) // 2
        sub_y = self.ty + 7
        if sub_y < self.h:
            for j, ch in enumerate(SUBTITLE):
                cv.put(sub_y, sub_x + j, ch, SUBTITLE_COLOR)

    def draw(self, t, text_on_top=False):
        cv = Canvas(self.w, self.h)
        shift = t * WAVE_SPEED
        for d in self.dust:
            d.draw(cv, t)
        back_b = [b for b in self.bands if not b.front]
        front_b = [b for b in self.bands if b.front]
        back_l = [l for l in self.leaves if not l.front]
        front_l = [l for l in self.leaves if l.front]
        for b in back_b:
            b.draw(cv, t, shift)
        for lf in back_l:
            lf.draw(cv, t)
        if not text_on_top:
            self.draw_text(cv)          # le vent et les feuilles du premier plan
        for b in front_b:               # passent par-dessus le texte
            b.draw(cv, t, shift)
        for lf in front_l:
            lf.draw(cv, t)
        if text_on_top:
            self.draw_text(cv, opaque=True)
        return cv


# --------------------------------------------------------------------------
# Banniere pour un outil CLI
# --------------------------------------------------------------------------
def _banner_width(largeur):
    cols = shutil.get_terminal_size((100, 24)).columns
    return largeur or max(TEXT_W + 10, min(BANNER_MAX_WIDTH, cols - 1))


def afficher_banniere(anime=True, duree=2.5, largeur=None, couleur=None, flux=None):
    """Affiche la banniere AirDP (9 lignes).

    anime   : joue l'animation sur place pendant `duree` secondes, puis fige
              la banniere. Desactivee automatiquement hors terminal.
    largeur : largeur en colonnes (par defaut : celle du terminal, 96 max).
    couleur : True / False ; par defaut, couleurs seulement dans un terminal.
    """
    out = flux or sys.stdout
    is_tty = out.isatty()
    color = is_tty if couleur is None else couleur
    h = BANNER_HEIGHT
    scene = Scene(_banner_width(largeur), h, compact=True)

    rows = shutil.get_terminal_size((100, 24)).lines
    if not (anime and is_tty and duree > 0 and rows > h):
        scene.leaves_beside_text()
        out.write(scene.draw(0, text_on_top=True).render(color=color) + "\n")
        out.flush()
        return

    # pas d'echo clavier pendant l'animation (sinon les touches s'impriment dedans)
    fd, old_attrs = None, None
    try:
        import termios
        if sys.stdin.isatty():
            fd = sys.stdin.fileno()
            old_attrs = termios.tcgetattr(fd)
            new = termios.tcgetattr(fd)
            new[3] &= ~(termios.ECHO | termios.ICANON)
            termios.tcsetattr(fd, termios.TCSADRAIN, new)
    except Exception:
        fd = None

    frames = max(1, int(round(duree * FPS)))
    scene.choreograph(frames)
    up = "\r\033[%dA" % (h - 1)
    done = 0
    out.write("\033[?25l")
    try:
        while done < frames:
            tick = time.time()
            frame = scene.draw(done).render(color=color)
            out.write((up if done else "") + frame)
            out.flush()
            scene.update(done)
            done += 1
            time.sleep(max(0.0, 1.0 / FPS - (time.time() - tick)))
    except KeyboardInterrupt:
        pass
    finally:
        while done < frames:        # Ctrl+C : on saute directement a la fin
            scene.update(done)
            done += 1
        # derniere image : le texte passe devant, pour une banniere bien lisible
        out.write(up + scene.draw(frames, text_on_top=True).render(color=color))
        out.write("\033[0m\033[?25h\n")
        out.flush()
        if old_attrs is not None:
            termios.tcflush(fd, termios.TCIFLUSH)
            termios.tcsetattr(fd, termios.TCSADRAIN, old_attrs)


# --------------------------------------------------------------------------
# Mode plein ecran (grande animation)
# --------------------------------------------------------------------------
def term_size():
    s = shutil.get_terminal_size((100, 30))
    return max(50, s.columns), max(16, s.lines)


def run_fullscreen(duration):
    out = sys.stdout
    fd, old_attrs = None, None
    if sys.stdin.isatty():
        try:
            import termios
            import tty
            fd = sys.stdin.fileno()
            old_attrs = termios.tcgetattr(fd)
            tty.setcbreak(fd)
        except Exception:
            fd = None
    out.write("\033[?1049h\033[?25l\033[2J")
    out.flush()
    start = time.time()
    try:
        size = term_size()
        scene = Scene(*size)
        t = 0
        while duration is None or time.time() - start < duration:
            tick = time.time()
            new_size = term_size()
            if new_size != size:
                size = new_size
                scene = Scene(*size)
                out.write("\033[2J")
            frame = scene.draw(t).render(newline="\r\n")
            out.write("\033[?2026h\033[H" + frame + "\033[?2026l")
            out.flush()
            scene.update(t)
            t += 1
            if fd is not None and select.select([sys.stdin], [], [], 0)[0]:
                if sys.stdin.read(1) in ("q", "Q", "\x1b"):
                    break
            time.sleep(max(0.0, 1.0 / FPS - (time.time() - tick)))
    except KeyboardInterrupt:
        pass
    finally:
        out.write("\033[0m\033[?25h\033[?1049l")
        out.flush()
        if old_attrs is not None:
            import termios
            termios.tcsetattr(fd, termios.TCSADRAIN, old_attrs)


def main():
    args = sys.argv[1:]
    duree = None
    if "--duree" in args:
        duree = float(args[args.index("--duree") + 1])
    if "--plein-ecran" in args and sys.stdout.isatty():
        run_fullscreen(duree)
    elif "--static" in args:
        afficher_banniere(anime=False, couleur="--plain" not in args)
    else:
        afficher_banniere(duree=2.5 if duree is None else duree,
                          couleur=False if "--plain" in args else None)


if __name__ == "__main__":
    main()
