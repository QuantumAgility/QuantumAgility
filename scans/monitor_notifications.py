"""Explicit local export of durable alerts; no arbitrary outbound destinations."""
from .models import MonitorRun

def alerts(after=0,limit=100):
    if type(after) is not int or after<0 or type(limit) is not int or not 1<=limit<=100:
        raise ValueError("invalid cursor or limit")
    rows=MonitorRun.objects.filter(pk__gt=after).order_by("pk")[:limit]
    result=[]
    cursor=after
    for run in rows:
        if not run.processed:
            break
        cursor=run.pk
        events=run.result.get("events",[])
        if events:
            result.append({"id":run.pk,"plan_id":run.plan_id,"job_id":run.job_id,"verdict":run.result.get("verdict"),"events":[{"kind":e["kind"]} for e in events]})
    return {"alerts":result,"next_cursor":cursor}
