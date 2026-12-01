"""Print the isolated diagnostic worker's registry-derived scope (JSON).  Read-only; prints references, never secret values."""

import json

from django.core.management.base import BaseCommand

from core.services.troubleshooting import diagnostic_scope


class Command(BaseCommand):
    help = "Registry-derived reach of the isolated diagnostic worker (targets + credential references)."

    def handle(self, *args, **options):
        self.stdout.write(json.dumps(diagnostic_scope.scope(), sort_keys=True))
