import tkinter as tk
from tkinter import filedialog, messagebox
from PIL import Image, ImageTk
from pathlib import Path
import glob


class App:
    def __init__(self, root):
        self.root = root
        root.title("QR Shield YOLO Labeler")
        root.geometry("1200x850")

        self.files = []
        self.i = 0
        self.img = None
        self.tkimg = None
        self.scale = 1
        self.ox = 0
        self.oy = 0
        self.boxes = []
        self.start = None
        self.rect = None
        self.cls = 0
        self.image_dir = None
        self.label_dir = None

        bar = tk.Frame(root)
        bar.pack(fill="x", padx=8, pady=8)

        buttons = [
            ("Open Images Folder", self.open_folder),
            ("Class 0: QR Code", lambda: self.setcls(0)),
            ("Class 1: Tamper Evidence", lambda: self.setcls(1)),
            ("Undo", self.undo),
            ("Clear", self.clear),
            ("Save", self.save),
            ("Previous", self.prev),
            ("Next", self.next)
        ]

        for text, cmd in buttons:
            tk.Button(
                bar,
                text=text,
                command=cmd
            ).pack(side="left", padx=2)

        self.info = tk.Label(
            root,
            text="Open images/train folder"
        )
        self.info.pack()

        self.status = tk.Label(
            root,
            text="Select class, then drag a box."
        )
        self.status.pack()

        self.c = tk.Canvas(
            root,
            bg="gray20"
        )
        self.c.pack(
            fill="both",
            expand=True,
            padx=8,
            pady=8
        )

        self.c.bind(
            "<ButtonPress-1>",
            self.down
        )

        self.c.bind(
            "<B1-Motion>",
            self.move
        )

        self.c.bind(
            "<ButtonRelease-1>",
            self.up
        )

    def open_folder(self):
        d = filedialog.askdirectory(
            title="Select images/train folder"
        )

        if not d:
            return

        self.image_dir = Path(d)

        if (
            self.image_dir.name.lower() == "train"
            and self.image_dir.parent.name.lower() == "images"
        ):
            self.label_dir = (
                self.image_dir.parent.parent
                / "labels"
                / "train"
            )
        else:
            self.label_dir = (
                self.image_dir / "labels"
            )

        self.label_dir.mkdir(
            parents=True,
            exist_ok=True
        )

        extensions = [
            "*.jpg",
            "*.jpeg",
            "*.png",
            "*.webp",
            "*.JPG",
            "*.JPEG",
            "*.PNG",
            "*.WEBP"
        ]

        self.files = []

        for ext in extensions:
            self.files.extend(
                glob.glob(
                    str(self.image_dir / ext)
                )
            )

        self.files = sorted(self.files)

        if not self.files:
            messagebox.showerror(
                "Error",
                "No images found."
            )
            return

        self.i = 0
        self.load()

    def setcls(self, c):
        self.cls = c

        if c == 0:
            name = "QR Code"
        else:
            name = "Tamper Evidence"

        self.status.config(
            text=f"Current class: {c} — {name}"
        )

    def load(self):
        self.img = Image.open(
            self.files[self.i]
        ).convert("RGB")

        self.boxes = []

        label_path = (
            self.label_dir
            / (Path(self.files[self.i]).stem + ".txt")
        )

        if label_path.exists():
            try:
                for line in label_path.read_text(
                    encoding="utf-8"
                ).splitlines():

                    parts = line.split()

                    if len(parts) == 5:
                        self.boxes.append(
                            tuple(
                                [int(parts[0])]
                                + [
                                    float(x)
                                    for x in parts[1:]
                                ]
                            )
                        )
            except Exception as e:
                messagebox.showerror(
                    "Label Read Error",
                    str(e)
                )

        self.root.update_idletasks()

        cw = max(
            self.c.winfo_width(),
            900
        )

        ch = max(
            self.c.winfo_height(),
            650
        )

        iw, ih = self.img.size

        self.scale = min(
            cw / iw,
            ch / ih,
            1
        )

        dw = int(iw * self.scale)
        dh = int(ih * self.scale)

        self.tkimg = ImageTk.PhotoImage(
            self.img.resize(
                (dw, dh)
            )
        )

        self.ox = (cw - dw) // 2
        self.oy = (ch - dh) // 2

        self.c.delete("all")

        self.c.create_image(
            self.ox,
            self.oy,
            image=self.tkimg,
            anchor="nw"
        )

        self.draw()

        self.info.config(
            text=(
                f"{self.i + 1}/{len(self.files)}  "
                f"{Path(self.files[self.i]).name}  "
                f"{iw}x{ih}"
            )
        )

    def norm(self, x1, y1, x2, y2):
        iw, ih = self.img.size

        xa = max(
            0,
            min(
                iw,
                (x1 - self.ox) / self.scale
            )
        )

        xb = max(
            0,
            min(
                iw,
                (x2 - self.ox) / self.scale
            )
        )

        ya = max(
            0,
            min(
                ih,
                (y1 - self.oy) / self.scale
            )
        )

        yb = max(
            0,
            min(
                ih,
                (y2 - self.oy) / self.scale
            )
        )

        xa, xb = sorted(
            (xa, xb)
        )

        ya, yb = sorted(
            (ya, yb)
        )

        return (
            (xa + xb) / 2 / iw,
            (ya + yb) / 2 / ih,
            (xb - xa) / iw,
            (yb - ya) / ih
        )

    def rectcoords(self, b):
        c, xc, yc, w, h = b

        iw, ih = self.img.size

        x1 = (
            self.ox
            + (xc - w / 2)
            * iw
            * self.scale
        )

        y1 = (
            self.oy
            + (yc - h / 2)
            * ih
            * self.scale
        )

        x2 = (
            self.ox
            + (xc + w / 2)
            * iw
            * self.scale
        )

        y2 = (
            self.oy
            + (yc + h / 2)
            * ih
            * self.scale
        )

        return x1, y1, x2, y2

    def draw(self):
        self.c.delete("box")

        for b in self.boxes:

            x1, y1, x2, y2 = (
                self.rectcoords(b)
            )

            if b[0] == 0:
                col = "lime"
                label = "QR"
            else:
                col = "red"
                label = "TAMPER"

            self.c.create_rectangle(
                x1,
                y1,
                x2,
                y2,
                outline=col,
                width=3,
                tags="box"
            )

            self.c.create_text(
                x1 + 4,
                y1 + 4,
                text=label,
                fill="white",
                anchor="nw",
                tags="box"
            )

    def down(self, e):
        if self.img is None:
            return

        self.start = (
            e.x,
            e.y
        )

        self.rect = self.c.create_rectangle(
            e.x,
            e.y,
            e.x,
            e.y,
            outline="yellow",
            width=2
        )

    def move(self, e):
        if self.rect:
            self.c.coords(
                self.rect,
                self.start[0],
                self.start[1],
                e.x,
                e.y
            )

    def up(self, e):
        if not self.start:
            return

        x1, y1 = self.start
        x2, y2 = e.x, e.y

        if self.rect:
            self.c.delete(self.rect)

        self.rect = None
        self.start = None

        if (
            abs(x2 - x1) < 8
            or abs(y2 - y1) < 8
        ):
            return

        box = (
            self.cls,
            *self.norm(
                x1,
                y1,
                x2,
                y2
            )
        )

        self.boxes.append(box)

        self.draw()

    def save(self):
        if not self.files:
            return

        try:
            self.label_dir.mkdir(
                parents=True,
                exist_ok=True
            )

            out = (
                self.label_dir
                / (
                    Path(
                        self.files[self.i]
                    ).stem
                    + ".txt"
                )
            )

            content = "\n".join(
                f"{int(c)} "
                f"{xc:.6f} "
                f"{yc:.6f} "
                f"{w:.6f} "
                f"{h:.6f}"
                for c, xc, yc, w, h
                in self.boxes
            )

            out.write_text(
                content + "\n",
                encoding="utf-8"
            )

            self.status.config(
                text=f"SAVED: {out}"
            )

            messagebox.showinfo(
                "Saved Successfully",
                f"Label saved successfully!\n\n"
                f"File:\n{out}\n\n"
                f"Boxes: {len(self.boxes)}"
            )

        except Exception as e:

            messagebox.showerror(
                "Save Error",
                str(e)
            )

    def undo(self):
        if self.boxes:
            self.boxes.pop()
            self.draw()

    def clear(self):
        self.boxes = []
        self.draw()

    def next(self):
        if self.files:
            self.save()

            self.i = min(
                self.i + 1,
                len(self.files) - 1
            )

            self.load()

    def prev(self):
        if self.files:
            self.save()

            self.i = max(
                0,
                self.i - 1
            )

            self.load()


root = tk.Tk()

app = App(root)

root.mainloop()