# $Id: objects.mk,v 1.3 2025/03/30 22:36:05 nanard Exp $
BASEOBJS = miniupnpd.o upnphttp.o upnpdescgen.o upnpsoap.o \
           upnpreplyparse.o minixml.o portinuse.o \
           upnpredirect.o getifaddr.o daemonize.o \
           options.o upnppermissions.o minissdp.o natpmp.o pcpserver.o \
           upnpglobalvars.o upnpevents.o upnputils.o getconnstatus.o \
           upnpstun.o upnppinhole.o pcplearndscp.o asyncsendto.o \
           getosversion.o

# sources in linux/ directory
LNXOBJS = getifstats.o ifacewatcher.o getroute.o

# sources for other binaries
# UPnP-Relay objects (only when configured with --enable-upnp-relay)
ifeq ($(UPNP_RELAY),1)
RELAYOBJS = upnp_relay/relay.o upnp_relay/registry.o upnp_relay/pending.o \
            upnp_relay/worker.o upnp_relay/util.o upnp_relay/upstream.o \
            upnp_relay/http_client.o upnp_relay/public_ip.o
endif

OTHEROBJS = miniupnpdctl.o testupnpdescgen.o testgetifstats.o \
            testupnppermissions.o testgetifaddr.o testgetroute.o \
            testssdppktgen.o testasyncsendto.o testportinuse.o testminissdp.o \
            testifacewatcher.o teststun.o testupnphttp.o
