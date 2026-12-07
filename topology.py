"""Схема стенда ЛР1 з точками запису трафіку ЛР4."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch


def box(ax, x, y, w, h, text, fc):
    # прямокутник вузла з підписом
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02", fc=fc, ec="black", lw=1.2))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=9)


def arrow(ax, x1, y1, x2, y2, text, color="black"):
    # стрілка напрямку запиту з підписом
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1), arrowprops=dict(arrowstyle="->", lw=1.6, color=color))
    ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 0.55, text, ha="center", fontsize=8, color=color)


fig, ax = plt.subplots(figsize=(11, 4.6))
ax.set_xlim(0, 11); ax.set_ylim(0, 4.6); ax.axis("off")
# мережі ЛР1
ax.add_patch(FancyBboxPatch((2.2, 0.4), 4.6, 3.4, boxstyle="round,pad=0.02", fc="#eaf2fb", ec="#5b8bd0", ls="--"))
ax.text(4.5, 3.55, "lab1-frontend 172.28.1.0/24", ha="center", fontsize=9, color="#2c5aa0")
ax.add_patch(FancyBboxPatch((6.0, 0.4), 4.6, 3.4, boxstyle="round,pad=0.02", fc="#fdf1e4", ec="#d08a3b", ls="--", alpha=0.6))
ax.text(8.6, 3.55, "lab1-backend 172.28.2.0/24 (internal)", ha="center", fontsize=9, color="#a0601c")

box(ax, 0.1, 1.6, 1.6, 0.9, "клієнт\ncurl на хості\n192.168.65.1", "#ffffff")
box(ax, 2.6, 1.6, 1.9, 0.9, "proxy (nginx)\n172.28.1.3:80", "#d6e6f7")
box(ax, 5.3, 1.6, 1.9, 0.9, "app (gunicorn)\n172.28.1.2 / 172.28.2.3\n:8000", "#d9f0d9")
box(ax, 8.6, 1.6, 1.8, 0.9, "db (redis)\n172.28.2.2:6379", "#f7e3cd")

arrow(ax, 1.7, 2.05, 2.6, 2.05, "HTTP :8080→:80")
arrow(ax, 4.5, 2.05, 5.3, 2.05, "HTTP/1.0 :8000")
arrow(ax, 7.2, 2.05, 8.6, 2.05, "RESP :6379")
# точки запису
ax.text(3.55, 1.05, "tcpdump -i any\nnormal / failure / recovered.pcap", ha="center", fontsize=8, color="#b00020",
        bbox=dict(fc="white", ec="#b00020"))
ax.text(9.5, 1.05, "tcpdump -i any\ndatabase.pcap", ha="center", fontsize=8, color="#b00020", bbox=dict(fc="white", ec="#b00020"))
ax.text(3.55, 2.85, "DNS 127.0.0.11 (resolver)", ha="center", fontsize=8, color="#555555")
plt.tight_layout()
plt.savefig("evidence/topology.png", dpi=160)
