from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [("scans","0014_job_publish_retries")]
    operations = [migrations.CreateModel(name="WorkerHealth", fields=[
        ("role",models.CharField(max_length=16,primary_key=True,serialize=False)),
        ("checked_at",models.DateTimeField()),
        ("broker_ok",models.BooleanField(default=False)),
    ])]
