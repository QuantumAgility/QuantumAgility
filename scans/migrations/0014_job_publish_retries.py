from django.db import migrations, models

class Migration(migrations.Migration):
    dependencies = [("scans", "0013_job_deadline")]
    operations = [
        migrations.AddField(model_name="job", name="publish_retries", field=models.PositiveSmallIntegerField(default=0, editable=False)),
    ]
