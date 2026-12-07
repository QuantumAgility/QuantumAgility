from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [("scans", "0011_private_approval_target_digest")]
    operations = [
        migrations.AddField(model_name="job", name="owner_token", field=models.UUIDField(null=True, editable=False)),
        migrations.AddField(model_name="job", name="heartbeat_at", field=models.DateTimeField(null=True, editable=False)),
        migrations.AddField(model_name="job", name="lease_until", field=models.DateTimeField(null=True, editable=False, db_index=True)),
    ]
