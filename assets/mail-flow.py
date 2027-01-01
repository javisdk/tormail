#!/usr/bin/env python3
"""Render the Tormail mail-flow diagram to assets/mail-flow.png."""
from PIL import Image, ImageDraw, ImageFont
from pathlib import Path

ROOT = Path(__file__).resolve().parent
W, H = 1600, 980
im = Image.new("RGB", (W, H), "#0b1020")
d = ImageDraw.Draw(im)

font_path = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
bold_path = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
mono_path = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
def font(size, bold=False, mono=False):
    p = mono_path if mono else (bold_path if bold else font_path)
    return ImageFont.truetype(p, size)

# Palette
white, muted = "#f1f5f9", "#a9b5ca"
blue, blue_bg = "#60a5fa", "#142741"
purple, purple_bg = "#c4b5fd", "#292344"
green, green_bg = "#6ee7b7", "#17352f"
amber, amber_bg = "#fbbf24", "#382d1a"
line, border = "#71809b", "#334155"

def rounded(box, fill, outline, radius=22, width=2):
    d.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)
def center_text(x, y, text, f, fill):
    d.text((x, y), text, font=f, fill=fill, anchor="mm")
def label(x, y, text, fill=muted, f=None):
    d.text((x, y), text, font=f or font(19, bold=True), fill=fill, anchor="mm")
def arrow(points, color=line, width=5, dash=False):
    # Draw orthogonal connector segments, optionally dashed.
    for (x1, y1), (x2, y2) in zip(points, points[1:]):
        if dash:
            import math
            length = math.hypot(x2-x1, y2-y1)
            ux, uy = (x2-x1)/length, (y2-y1)/length
            pos = 0
            while pos < length-10:
                end = min(pos+13, length-9)
                d.line((x1+ux*pos,y1+uy*pos,x1+ux*end,y1+uy*end), fill=color, width=width)
                pos += 23
        else:
            d.line((x1,y1,x2,y2), fill=color, width=width)
    x1,y1=points[-2]; x2,y2=points[-1]
    import math
    ang=math.atan2(y2-y1,x2-x1); L=17; spread=.55
    d.polygon([(x2,y2),(x2-L*math.cos(ang-spread),y2-L*math.sin(ang-spread)),(x2-L*math.cos(ang+spread),y2-L*math.sin(ang+spread))],fill=color)

# Header
label(W//2, 70, "Tormail · Mail flow", white, font(42, bold=True))
label(W//2, 122, "Internal mail over a Tor v3 onion service", muted, font(23))
# Main flow cards
client=(75,245,365,520); onion=(475,245,755,520); services=(865,205,1515,615)
# connections drawn behind nodes
arrow([(365,340),(475,340)], blue, 6)
arrow([(365,440),(475,440)], blue, 6)
arrow([(755,340),(830,340),(830,310),(865,310)], purple, 6)
arrow([(755,440),(830,440),(830,505),(865,505)], purple, 6)
# Labels on links
rounded((375,300,465,337), "#101a2d", border, 12, 1); center_text(420,318,"SMTP 587",font(16,bold=True),blue)
rounded((375,460,465,497), "#101a2d", border, 12, 1); center_text(420,478,"IMAP 143",font(16,bold=True),blue)
rounded((768,274,856,311), "#101a2d", border, 12, 1); center_text(812,292,"587",font(16,bold=True),purple)
rounded((768,516,856,553), "#101a2d", border, 12, 1); center_text(812,534,"143",font(16,bold=True),purple)
# Clients
rounded(client, blue_bg, blue)
label(220,280,"MAIL CLIENTS",blue,font(18,bold=True))
rounded((105,310,335,392),"#101a2d","#345071",16,1)
center_text(220,339,"Thunderbird",font(23,bold=True),white)
center_text(220,369,"local Tor SOCKS5",font(16),muted)
rounded((105,408,335,490),"#101a2d","#345071",16,1)
center_text(220,437,"K-9 Mail",font(23,bold=True),white)
center_text(220,467,"via Orbot / Tor",font(16),muted)
# onion
rounded(onion,purple_bg,purple)
label(615,280,"TOR NETWORK",purple,font(18,bold=True))
center_text(615,355,"Tor v3",font(31,bold=True),white)
center_text(615,400,"onion service",font(25,bold=True),white)
center_text(615,457,"forwards published ports",font(17),muted)
center_text(615,486,"to server loopback",font(17),muted)
# boundary
rounded(services,"#0e1925",border,28,2)
label(1190,240,"SERVER · LOOPBACK ONLY",green,font(18,bold=True))
# service boxes
rounded((900,280,1190,395),green_bg,green,18)
center_text(1045,321,"Postfix",font(26,bold=True),white)
center_text(1045,357,"SMTP · 127.0.0.1:587",font(17,mono=True),green)
rounded((1220,280,1480,395),green_bg,green,18)
center_text(1350,321,"Dovecot",font(26,bold=True),white)
center_text(1350,357,"IMAP · 127.0.0.1:143",font(17,mono=True),green)
# SASL internal link
arrow([(1190,337),(1220,337)], amber, 4)
label(1205,420,"SASL Unix socket",amber,font(14,bold=True))
# Storage
rounded((990,470,1400,565),"#162b26","#4d987a",17,2)
center_text(1195,508,"Maildir · /var/vmail",font(25,bold=True),white)
center_text(1195,541,"local mailbox storage",font(16),green)
arrow([(1045,395),(1045,435),(1125,435),(1125,470)],green,4)
arrow([(1350,395),(1350,470)],green,4)
# Backup separate branch beneath
rounded((330,700,1270,895),"#211d15",amber,25,2)
label(800,744,"SEPARATE BACKUP PATH",amber,font(20,bold=True))
rounded((440,780,780,860),"#15271f",green,16,2)
center_text(610,811,"Maildir + server data",font(21,bold=True),white)
center_text(610,840,"source files",font(16),muted)
rounded((890,780,1160,860),amber_bg,amber,16,2)
center_text(1025,811,"AES-256 GPG",font(22,bold=True),white)
center_text(1025,840,"encrypted archive · /backup",font(15),amber)
arrow([(780,820),(890,820)],amber,5,True)
label(835,875,"backup-encrypted.sh",amber,font(14,mono=True))
# visual separation and footer notes
center_text(800,932,"SMTP submission and IMAP access are authenticated; port 25 and external relay are disabled.",font(17),muted)
center_text(800,960,"GPG backup is independent of the client mail connection.",font(16),muted)

im.save(ROOT / "mail-flow.png", format="PNG", optimize=True)
