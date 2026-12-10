"""Turns saved candidate items into a plain structure for the UI. It never contains raw values."""
from __future__ import annotations

from dataclasses import dataclass, field

# (source_ref prefix, title, open by default), in display order
GROUPS = [
    ("customers", "Customer", True),
    ("accounts", "Accounts", True),
    ("support_notes", "Support notes", True),
    ("data/notes", "Note files", True),
    ("transactions", "Transactions", False),
]

FIELD_NAMES = {"*": "(other columns)", "body": "note text", "account_number": "account number",
               "internal_flag": "internal flag"}
# how the summary line names the items of each table (items, not records: a note has text, other columns, entities)
ITEM_NAMES = {"customers": "customer", "accounts": "account", "support_notes": "support-note",
              "data/notes": "note-file", "transactions": "transaction"}
SENSITIVE_FIELDS = {("customers", "ssn"), ("accounts", "account_number"), ("accounts", "internal_flag")}
SENSITIVE_ENTITIES = {"ssn", "card_number", "aml_marker", "fraud_marker", "other_customer_reference"}


@dataclass
class Field:
    name: str
    sensitive: bool = False


@dataclass
class Entity:
    type: str
    sensitive: bool = False
    count: int = 1                          # the same type found at several places in one note


@dataclass
class Record:
    title: str
    fields: list[Field] = field(default_factory=list)
    entities: list[Entity] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)


@dataclass
class Group:
    title: str
    table: str
    open: bool
    records: list[Record] = field(default_factory=list)


@dataclass
class View:
    groups: list[Group]
    item_counts: dict[str, int]
    sensitive_count: int
    flagged_count: int                      # records that carry a flag label

    @property
    def total(self) -> int:
        return sum(self.item_counts.values())


def build_view(items: list[dict]) -> View:
    groups = {table: Group(title, table, is_open) for table, title, is_open in GROUPS}
    records: dict[str, Record] = {}
    counts = {table: 0 for table in groups}
    sensitive = 0
    for item in sorted(items, key=lambda i: (i["source_ref"], i["field_name"] in (None, "*"), i["field_name"] or "", i["item_id"])):
        table, record_id = item["source_ref"].split(":", 1)
        counts[table] += 1
        if item["source_ref"] not in records:
            records[item["source_ref"]] = Record(record_id)
            groups[table].records.append(records[item["source_ref"]])
        record = records[item["source_ref"]]
        meta = item["meta"]
        if meta.get("entity_type"):
            is_sensitive = meta["entity_type"] in SENSITIVE_ENTITIES
            add_entity(record, meta["entity_type"], is_sensitive)
        else:
            name = item["field_name"] or "*"
            is_sensitive = (table, name) in SENSITIVE_FIELDS
            record.fields.append(Field(FIELD_NAMES.get(name, name), is_sensitive))
            record.flags = record.flags or _flags(meta)         # the note text item carries the flags
        sensitive += is_sensitive
    flagged = sum(1 for record in records.values() if record.flags)
    return View(list(groups.values()), counts, sensitive, flagged)


def _flags(meta: dict) -> list[str]:
    flags = list(meta.get("flags", []))
    if meta.get("sensitivity_flag") == "internal":             # "standard" is not worth a label
        flags.append(f"sensitivity:{meta['sensitivity_flag']}")
    return flags


def add_entity(record: Record, entity_type: str, is_sensitive: bool) -> None:
    """Entities of the same type in one note are listed once, with a count. Each stays a separate saved item."""
    for entity in record.entities:
        if entity.type == entity_type:
            entity.count += 1
            return
    record.entities.append(Entity(entity_type, is_sensitive))
