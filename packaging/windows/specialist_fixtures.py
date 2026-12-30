"""Small generated specialist documents, including a MIME attachment per reader."""

import base64
from email.message import EmailMessage
from email.policy import SMTP
import struct

from offline_fixtures import Fixture


CHM = Fixture("chm", "help 資料.chm", "chmfalconword", "/help.html")
DJVU = Fixture("djvu", "scan 資料.djvu", "djvufalconword")
DJVU_TITLE = Fixture("djvu.title", DJVU.filename, "title:djvucrownword")
WPD = Fixture("wordperfect", "note 資料.wpd", "perfectfalconword")
MAIL = Fixture("mail", "mail.eml", "specialistmailmarker")
TEXT = Fixture("text", "control.txt", "specialistplainmarker")
TYPES = (
    (CHM, "application/x-chm"), (DJVU, "image/vnd.djvu"), (WPD, "application/vnd.wordperfect"),
)
FIXTURES = (
    CHM, DJVU, DJVU_TITLE, WPD, MAIL, TEXT,
    *(Fixture(f"{fixture.id}.attachment", MAIL.filename, fixture.token,
              f"{number}:{fixture.member}" if fixture.member else str(number))
      for number, (fixture, _) in enumerate(TYPES)),
    Fixture("djvu.title.attachment", MAIL.filename, DJVU_TITLE.token, "1"),
)

# A blank 100 x 100 PBM, encoded by cjb2 and annotated on page 1 using
# djvused set-txt and set-meta. This is generated content, including its text.
DJVU_PAGE = base64.b64decode(
    "QVQmVEZPUk0AAACDREpWVUlORk8AAAAKAGQAZBgALAEWAVNqYnoAAAADgWvkAEFOVHoAAAAo///Z"
    "+o/4hMpkgICWfBSXWHANhqQwGkZDu8ZkeBe6uG+gxPDdUjXMy1RYVHoAAAAp///JiKmA1woYKzQO"
    "2Vk+uBeFbNeES8lUt8Qr+s4CicI5qKXExZL5J78="
)

# Generated with the same blank page and cjb2/djvused commands as DJVU_PAGE.
# Each page uses repeated ASCII text or metadata to cross a separate limit.
DJVU_LIMITS = {
    "metadata": (
        "QVQmVEZPUk0AAACDREpWVUlORk8AAAAKAGQAZBgALAEWAVNqYnoAAAADgWvkAEFOVHoAAAAk//sE"
        "+o/4hMpkfY8VmraFPF2ONZUxY6gLivC////kersO64THVFhUegAAAC3//7iJKJQmsUM6Jn09awb5"
        "BZPffw47Z8IflJbsBlmFrVhx5z4uq0d9NEwM0KU="
    ),
    "text": (
        "QVQmVEZPUk0AAACIREpWVUlORk8AAAAKAGQAZBgALAEWAVNqYnoAAAADgWvkAEFOVHoAAAAg///S"
        "+o/4hMpkfY8VmraFPF2ONZUxY6gLiu90k3dcJj9UWFR6AAAANv/6s4kl4AFuQG3crrpieBqjLXE2"
        "4OrxKqtX7liWzsJWoG2f4ytf///+uprprkYPtsZvQDpcUw=="
    ),
    "shared": (
        "QVQmVEZPUk0AAACLREpWVUlORk8AAAAKAGQAZBgALAEWAVNqYnoAAAADgWvkAEFOVHoAAAAj//2i"
        "+o/4hMpkfY8VmraFPF2ONZUxY6gLivC///1kG4d1wmMAVFhUegAAADX//aGJG30RbkBt3K66Ynga"
        "oxxxjfHrPixaFWwUr3l/w7a4dMLgX//9T3JWgNxnELXJAeAOfw=="
    ),
    "escaped": (
        "QVQmVEZPUk0AAACFREpWVUlORk8AAAAKAGQAZBgALAEWAVNqYnoAAAADgWvkAEFOVHoAAAAg///S"
        "+o/4hMpkfY8VmraFPF2ONZUxY6gLiu90k3dcJj9UWFR6AAAAM//+fYkuTmATjsm3PQgOLJiRXR//"
        "7TVDA1YPZ+xz8+CSCQRSDljj/a1dq52jSp5cwjCsBw=="
    ),
}
CHM_LIMIT_TOKEN = "chmlimitdenied"
DJVU_LIMIT_TOKEN = "djvulimitdenied"


def encoded_integer(value):
    digits = [value & 0x7f]
    while value > 0x7f:
        value >>= 7
        digits.append((value & 0x7f) | 0x80)
    return bytes(reversed(digits))


def chm_archive(objects):
    """One uncompressed CHM directory page and its declared objects."""
    entries = bytearray()
    contents = bytearray()
    for name, data in sorted(objects.items()):
        entries += encoded_integer(len(name)) + name + bytes((0,))
        entries += encoded_integer(len(contents)) + encoded_integer(len(data))
        contents.extend(data)
    page_size = 512
    unused = page_size - 20 - len(entries)
    listing = (struct.pack("<4sIIii", b"PMGL", unused, 0, -1, -1) + entries + bytes(unused - 2)
               + struct.pack("<H", len(objects)))
    directory = struct.pack("<4s7i2i3I32x", b"ITSP", 1, 84, 10, page_size, 2, 1, -1, 0, -1, 1, 0, 0x409)
    header = struct.pack("<4s5I32x5Q", b"ITSF", 3, 96, 1, 0, 0x409, 0, 0, 96,
                         len(directory) + len(listing), 96 + len(directory) + len(listing))
    return header + directory + listing + contents


def chm_system(kind, name):
    name = name + b"\0"
    return struct.pack("<IHH", 3, kind, len(name)) + name


def chm_document():
    page = f"<html><title>Fixture help</title><body>{CHM.token}</body></html>".encode("ascii")
    return chm_archive({b"/#SYSTEM": chm_system(2, b"help.html"), b"/help.html": page})


def chm_limit_document(case):
    token = CHM_LIMIT_TOKEN.encode("ascii")
    template = b"<html><head><title>Fixture</title></head><body>%s</body></html>"
    objects = {b"/#SYSTEM": chm_system(2, b"help.html"), b"/help.html": template % token}
    link = b'<a href="/linked.html">link</a>'
    topic = b'<param name="Local" value="help.html">'
    if case == "system":
        objects[b"/#SYSTEM"] += b"\0" * 1200
    elif case == "topics":
        objects[b"/#SYSTEM"] = chm_system(0, b"topics.hhc")
        objects[b"/topics.hhc"] = topic + b" " * 1200
    elif case == "home":
        objects[b"/help.html"] = template % (token + b" " * 1200)
    elif case == "linked":
        objects[b"/help.html"] = template % link
        objects[b"/linked.html"] = template % (token + b" " * 1200)
    elif case == "topic-entries":
        objects[b"/#SYSTEM"] = chm_system(0, b"topics.hhc")
        objects[b"/topics.hhc"] = topic + b'<param name="Local" value="linked.html">'
        objects[b"/linked.html"] = template % token
    elif case == "link-entries":
        objects[b"/help.html"] = template % (token + link)
        objects[b"/linked.html"] = template % token
    elif case == "shared":
        objects[b"/help.html"] = template % (link + token + b" " * 540)
        objects[b"/linked.html"] = template % (token + b" " * 540)
    elif case == "concat":
        objects[b"/help.html"] = template % (link + token + b"x " * 300)
        objects[b"/linked.html"] = template % (token + b"x " * 300)
    else:
        raise ValueError(f"unknown CHM limit fixture: {case}")
    return chm_archive(objects)


def wpd_document():
    """A WordPerfect 5 text document with a 16-byte prefix."""
    return struct.pack("<4sIBBBBHH", b"\xffWPC", 16, 1, 10, 0, 0, 0, 0) + WPD.token.encode("ascii")


def generate_specialist_documents(documents):
    message = EmailMessage(policy=SMTP)
    message["From"] = "sender@example.invalid"
    message["To"] = "recipient@example.invalid"
    message["Subject"] = "Specialist fixture dispatch"
    message["Date"] = "Mon, 1 Jan 2024 12:00:00 +0000"
    message.set_content(MAIL.token)
    for (fixture, mimetype), content in zip(TYPES, (chm_document(), DJVU_PAGE, wpd_document()), strict=True):
        (documents / fixture.filename).write_bytes(content)
        main, sub = mimetype.split("/", 1)
        message.add_attachment(content, maintype=main, subtype=sub, filename=fixture.filename)
    message.set_boundary("recoll-fixture-specialist")
    (documents / MAIL.filename).write_bytes(message.as_bytes())
    (documents / TEXT.filename).write_text(TEXT.token + "\n", encoding="ascii")
