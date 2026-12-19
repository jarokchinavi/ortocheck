"""The Changes map page (Owner, Dec 7): an assistant drawn as an inline SVG mind map (no
script), changed parts lit (waiting amber, active teal) with a count badge, every node a
link to a detail view, Cancel for waiting changes, and the owner's own notes on any node.
Made-up data only, a fake clock."""

import re
from html import unescape

from tests.dashboard_kit import ME, Clock, csrf, field, form, login, make_app, page_csrf, setup

MAP = "/dashboard/assistants/shop-bot/changes"
EVIL = '<script>alert(1)</script><img src=x onerror="y()">'


def ready(tmp_path, change=True):
    """An app whose card file changed once at a restart: a looser change (waits) and a
    stricter one (works at once). Returns (client, secret)."""
    clock = Clock()
    client = make_app(tmp_path, clock=clock)
    secret, _ = setup(client)
    if change:
        path = tmp_path / "shop.card"
        text = path.read_text().replace("needs a person for: close_account\n", "")
        path.write_text(text + "every refund waits for my Yes\n")
    client = make_app(tmp_path, clock=clock)
    assert login(client, secret).status_code == 303
    act = {"helper_id": "shop-bot", "tool": "search_docs", "args": {"q": "hours"}}
    assert client.post("/check/action", headers=ME, json=act).status_code == 200
    return client, secret


def part_open(page, label):
    """Is the <details> part whose summary starts with `label` open?"""
    found = re.search(r'<details class="cm-part[^"]*"( open)?><summary><span class="cm-name">'
                      + re.escape(label), page)
    assert found, label
    return bool(found.group(1))


def part_classes(page, label):
    found = re.search(r'<details class="(cm-part[^"]*)"[^>]*><summary><span class="cm-name">'
                      + re.escape(label), page)
    assert found, label
    return found.group(1).split()


def line_link(page, label):
    found = re.search(r'<a class="[^"]*" href="([^"]+)">' + re.escape(label), page)
    assert found, label
    return unescape(found.group(1))


def test_page_renders_a_map_with_no_script(tmp_path):
    client, _ = ready(tmp_path)
    r = client.get(MAP)
    assert r.status_code == 200
    page = r.text
    assert "How it works" in page and "<svg" not in page.split("<main>")[1]
    assert "<script" not in page.lower()
    for part in ("Actions", "Money limits", "Links / websites", "Payees",
                 "Customer data & replies".replace("&", "&amp;"), "Needs a person",
                 "Mode & end date".replace("&", "&amp;"), "Notes"):  # fmt: skip
        assert f'<span class="cm-name">{part}</span>' in page
    assert "may use search_docs" in page  # a line of the part
    assert "script-src" not in r.headers["content-security-policy"]


def test_collapsed_by_default_and_details_only_when_opened(tmp_path):
    client, _ = ready(tmp_path)
    page = client.get(MAP).text
    assert "<details" in page and " open>" not in page  # nothing is open at first
    assert 'id="detail"' not in page
    for part in ("Actions", "Needs a person", "Notes"):
        assert part_open(page, part) is False
    opened = client.get(MAP + "?node=person").text  # the no-script link opens one part
    assert part_open(opened, "Needs a person") is True
    assert part_open(opened, "Actions") is False
    assert opened.count(" open>") == 1 and opened.count('id="detail"') == 1
    leaf = client.get(MAP + "?node=p%3Aneeds_person%3Aclose_account").text
    assert part_open(leaf, "Needs a person") is True and leaf.count(" open>") == 1
    assert 'id="detail"' in leaf and "Close</a>" in leaf


def test_changed_part_is_lit_with_the_right_count_and_colour(tmp_path):
    client, _ = ready(tmp_path)
    page = client.get(MAP).text
    assert "wait" in part_classes(page, "Needs a person")
    assert "lit" in part_classes(page, "Needs a person")
    assert "lit" not in part_classes(page, "Actions") and "wait" not in part_classes(page, "Actions")
    assert "changed 2 times" in page
    summary = re.search(r'<summary><span class="cm-name">Needs a person</span>(.*?)</summary>', page)
    assert 'class="cm-badge wait"' in summary.group(1) and "Waiting" in summary.group(1)
    assert 'class="cm-badge' not in re.search(
        r'<summary><span class="cm-name">Actions</span>(.*?)</summary>', page).group(1)


def test_root_counts_all_changes(tmp_path):
    client, _ = ready(tmp_path)
    page = client.get(MAP).text
    assert "changed 2 times" in page


def test_nothing_changed_is_not_lit(tmp_path):
    client, _ = ready(tmp_path, change=False)
    page = client.get(MAP).text
    assert "cm-badge" not in page.split("<main>")[1] and "cm-wait" not in page.split("<main>")[1]
    assert not re.search(r'class="cm-part[^"]*(lit|wait)', page)
    assert "Nothing here has changed yet." in page


def test_node_link_opens_the_right_detail(tmp_path):
    client, _ = ready(tmp_path)
    page = client.get(MAP).text
    href = line_link(page, "needs a person for close_account")
    assert href.endswith("#detail") and "node=p%3Aneeds_person%3Aclose_account" in href
    detail = client.get(href.split("#")[0]).text
    assert "needs a person for close_account" in detail
    assert "Waiting" in detail and "Looser: waits 24 hours" in detail
    assert "there → not there" in detail
    assert "Cancel this change" in detail
    assert "every refund waits for my Yes" not in detail.split('id="detail"')[1].split("</details>")[0]
    other = client.get(line_link(page, "every refund waits for my Yes").split("#")[0]).text
    chosen = other.split('id="detail"')[1].split("</details>")[0]  # only the opened line
    assert "Stricter: works at once" in chosen and "Active" in chosen
    assert "Cancel this change" not in chosen


def test_branch_link_lists_its_changes_and_unknown_node_falls_back(tmp_path):
    client, _ = ready(tmp_path)
    branch = client.get(f"{MAP}?node=person").text
    section = branch.split('id="detail"')[1]
    assert "needs a person for close_account" in section and "every refund waits" in section
    assert "Waiting" in section
    root = client.get(f"{MAP}?node=%3Cscript%3E").text
    assert part_open(root, "Actions") is False and "<script>" not in root


def test_cancel_a_waiting_change(tmp_path):
    client, _ = ready(tmp_path)
    page = client.get(f"{MAP}?node=person").text
    r = form(client, "/dashboard/waiting/cancel-raise", csrf=csrf(page),
             raise_id=field(page, "raise_id"), back="changes:shop-bot")  # fmt: skip
    assert "Are you sure?" in r.text and "old rule stays" in r.text
    assert f'href="{MAP}"' in r.text  # back to the map
    r = form(client, "/dashboard/confirm", csrf=csrf(r.text), confirm=field(r.text, "confirm"))
    assert r.status_code == 303 and r.headers["location"] == MAP + "?done=cancelled"
    after = client.get(MAP + "?node=person").text
    assert "Cancelled" in after and "Cancel this change" not in after
    assert "wait" not in part_classes(after, "Needs a person")


def test_notes_add_edit_delete_and_count(tmp_path):
    client, _ = ready(tmp_path)
    url = MAP + "/notes"
    node = "p:needs_person:close_account"
    token = page_csrf(client, MAP)
    r = form(client, url, csrf=token, action="add", node=node, text="Asked Sam on Monday.")
    assert r.status_code == 303 and "done=note_added" in r.headers["location"]
    page = client.get(r.headers["location"]).text
    assert "Your note is saved." in page and "Asked Sam on Monday." in page
    assert "1 note<" in page  # the badge says 1 note
    note_id = field(page, "note_id")
    # edit
    edit_page = client.get(f"{MAP}?node={node.replace(':', '%3A')}&edit={note_id}").text
    assert 'name="action" value="edit"' in edit_page and "Asked Sam on Monday." in edit_page
    r = form(client, url, csrf=token, action="edit", node=node, note_id=note_id,
             text="Sam said fine.")  # fmt: skip
    assert "done=note_saved" in r.headers["location"]
    page = client.get(r.headers["location"]).text
    assert "Sam said fine." in page and "Asked Sam on Monday." not in page
    # the Notes branch collects it
    notes = client.get(MAP + "?node=notes").text
    assert "Sam said fine." in notes and "on needs a person for close_account" in notes
    assert re.search(r'<span class="cm-name">Notes</span><span class="cm-idx">Part 08</span><span class="cm-tags"><span class="cm-notes">1 note</span>', notes)
    # a second note counts 2
    form(client, url, csrf=token, action="add", node=node, text="Second.")
    assert "2 notes<" in client.get(MAP).text
    # delete
    r = form(client, url, csrf=token, action="delete", node=node, note_id=note_id)
    assert "done=note_deleted" in r.headers["location"]
    page = client.get(r.headers["location"]).text
    assert "Sam said fine." not in page and "Second." in page
    # deleting something that is not there changes nothing
    r = form(client, url, csrf=token, action="delete", node=node, note_id="nt_doesnotexist1")
    assert "note_gone" in r.headers["location"]


def test_note_rules_length_empty_and_other_assistant(tmp_path):
    client, _ = ready(tmp_path)
    url, token = MAP + "/notes", page_csrf(client, MAP)
    for text in ("", "   ", "x" * 501, "1\n2\n3\n4\n5\n6"):
        r = form(client, url, csrf=token, action="add", node="root", text=text)
        assert "note_bad" in r.headers["location"]
    r = form(client, url, csrf=token, action="add", node="root", text="y" * 500)
    assert "note_added" in r.headers["location"]
    r = form(client, "/dashboard/assistants/nobody/changes/notes", csrf=token, action="add",
             node="root", text="x")  # fmt: skip
    assert r.headers["location"] == "/dashboard/assistants"


def test_notes_are_escaped(tmp_path):
    client, _ = ready(tmp_path)
    token = page_csrf(client, MAP)
    form(client, MAP + "/notes", csrf=token, action="add", node="root", text=EVIL)
    for url in (MAP, MAP + "?node=notes"):
        page = client.get(url).text
        assert "<script>alert" not in page and "<img src=x" not in page
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_notes_are_sealed_in_the_file(tmp_path):
    client, _ = ready(tmp_path)
    form(client, MAP + "/notes", csrf=page_csrf(client, MAP), action="add", node="root",
         text="Private words 7731")  # fmt: skip
    raw = b"".join(p.read_bytes() for p in tmp_path.glob("orto_owner_notes.db*") if p.suffix != ".key")
    assert raw and b"Private words" not in raw
    assert (tmp_path / "orto_owner_notes.db.key").stat().st_mode & 0o777 == 0o600


def test_csrf_and_site_checks_refuse_note_posts(tmp_path):
    client, _ = ready(tmp_path)
    url = MAP + "/notes"
    assert form(client, url, csrf="wrong", action="add", node="root", text="x").status_code == 403
    assert form(client, url, action="add", node="root", text="x").status_code == 403
    r = form(client, url, headers={"Sec-Fetch-Site": "cross-site"}, csrf=page_csrf(client, MAP),
             action="add", node="root", text="x")  # fmt: skip
    assert r.status_code in (400, 403)
    assert "Your notes" in client.get(MAP).text and "No notes yet." in client.get(MAP).text
    # a cancel without csrf is refused as before
    r = form(client, "/dashboard/waiting/cancel-raise", raise_id="cc_x", back="changes:shop-bot")
    assert r.status_code == 403


def test_only_the_logged_in_owner(tmp_path):
    client, secret = ready(tmp_path)
    token = page_csrf(client, MAP)
    client.cookies.clear()
    for url in (MAP, "/dashboard/changes", MAP + "?node=notes"):
        r = client.get(url, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/dashboard"
    r = form(client, MAP + "/notes", csrf=token, action="add", node="root", text="x")
    assert r.status_code == 403
    assert client.get("/dashboard/assistants/nobody/changes").status_code in (200, 303)


def test_menu_and_assistants_page_link_to_the_map(tmp_path):
    client, _ = ready(tmp_path)
    assistants = client.get("/dashboard/assistants").text
    assert f'href="{MAP}"' in assistants and "Changes map</a>" in assistants
    assert 'href="/dashboard/">Changes map</a>' in assistants  # the menu (home)
    r = client.get("/dashboard/changes", follow_redirects=False)  # one assistant: straight to it
    assert r.status_code == 303 and r.headers["location"] == MAP
    assert client.get("/dashboard/assistants/nobody/changes", follow_redirects=False
                      ).headers["location"] == "/dashboard/assistants"


def test_theme_switch_cookie_and_data_theme(tmp_path):
    client, _ = ready(tmp_path)
    assert '<html lang="en" data-theme="dark">' in client.get(MAP).text  # default
    token = page_csrf(client, MAP)
    r = form(client, "/dashboard/theme", csrf=token, theme="light", back=MAP + "?node=money")
    assert r.status_code == 303 and r.headers["location"] == MAP + "?node=money"
    cookie = r.headers["set-cookie"].lower()
    assert "orto_theme=light" in cookie and "httponly" in cookie and "samesite=lax" in cookie
    assert 'data-theme="light"' in client.get(MAP).text
    form(client, "/dashboard/theme", csrf=token, theme="device", back=MAP)
    page = client.get(MAP).text
    assert "<html lang=\"en\">" in page and "data-theme=" not in page.split("<body>")[0]


def test_bad_theme_cookie_is_ignored_and_back_stays_on_dashboard(tmp_path):
    client, _ = ready(tmp_path)
    client.cookies.set("orto_theme", '"><script>x</script>', path="/dashboard")
    page = client.get(MAP).text
    assert 'data-theme="dark"' in page and "<script" not in page.lower()
    token = page_csrf(client, MAP)
    r = form(client, "/dashboard/theme", csrf=token, theme="pink", back="//evil.test/x")
    assert r.headers["location"] == "/dashboard/" and "set-cookie" not in r.headers


def test_theme_switch_needs_csrf(tmp_path):
    client, _ = ready(tmp_path)
    r = form(client, "/dashboard/theme", csrf="wrong", theme="light", back=MAP)
    assert r.status_code == 403 and "set-cookie" not in r.headers
