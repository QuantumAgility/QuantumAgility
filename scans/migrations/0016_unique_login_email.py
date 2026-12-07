from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("scans", "0015_worker_health")]
    operations = [
        migrations.RunSQL(
            "CREATE UNIQUE INDEX qa_user_email_lower_unique ON auth_user (LOWER(email)) WHERE email <> ''",
            "DROP INDEX qa_user_email_lower_unique",
        ),
    ]
