from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [("scans", "0012_job_lease")]
    operations = [
        migrations.AddField(model_name="job", name="deadline_at", field=models.DateTimeField(null=True, editable=False, db_index=True)),
    ]
