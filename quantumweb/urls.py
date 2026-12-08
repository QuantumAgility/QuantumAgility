from django.contrib import admin
from django.urls import path,include
from rest_framework.routers import DefaultRouter
from scans.views import ScanViewSet,dashboard
router=DefaultRouter()
router.register("scans",ScanViewSet)
urlpatterns=[path("",dashboard),path("admin/",admin.site.urls),path("api/",include(router.urls))]

from scans.job_views import launch, cancel
urlpatterns += [path("jobs/launch/",launch),path("jobs/<int:job_id>/cancel/",cancel,name="job_cancel")]
from scans.assurance_views import assurance
urlpatterns += [path("assurance/<str:section>/",assurance)]
from scans.workspace import workspace,report,download
urlpatterns += [path("workspace/<str:section>/",workspace),path("reports/<int:pk>/",report),path("reports/<int:pk>/download/",download)]

from django.contrib.auth.views import LogoutView
urlpatterns += [path("logout/", LogoutView.as_view(next_page="/admin/login/"), name="logout")]
from two_factor.urls import urlpatterns as otp_urls
urlpatterns += [path('', include(otp_urls))]
from scans.security_views import security_dashboard
urlpatterns += [path('security/', security_dashboard, name='security_dashboard')]
from scans.security_views import active_sessions, terminate_session
urlpatterns += [path('security/sessions/', active_sessions, name='active_sessions'), path('security/sessions/terminate/', terminate_session, name='terminate_session')]
from scans.security_views import terminate_other_sessions, export_events
urlpatterns += [path('security/sessions/terminate-others/', terminate_other_sessions, name='terminate_other_sessions'), path('security/export/<str:format>/', export_events, name='export_events')]

from scans.cbom_views import dashboard as cbom_dashboard, download as cbom_download
urlpatterns += [path("cbom/",cbom_dashboard,name="cbom_dashboard"),path("cbom/<int:pk>/<str:format>/",cbom_download,name="cbom_download")]
from scans.monitor_views import dashboard as monitoring_dashboard
urlpatterns += [path("monitoring/",monitoring_dashboard,name="monitoring_dashboard")]
