import re

ACTION_NAMES = {"show", "load", "init", "initialize", "start", "track", "capture",
                "logevent", "log", "showad", "loadad", "showinterstitial",
                "loadinterstitial", "showbanner", "loadbanner", "showrewarded",
                "loadrewarded", "initializeads", "initads", "initsdk", "identify",
                "screen", "flush", "startupdateflow", "checkforupdate"}
# Token-sequence polarity patterns (camelCase split). Substring matching
# misread casinoAds / hasAdapter / hideAdsEnabled, so patterns are tokens.
FALSE_HIDES = [("show", "ads"), ("show", "ad"), ("show", "interstitial"),
               ("show", "banner"), ("show", "rewarded"),
               ("ads", "enabled"), ("is", "enabled"), ("telemetry", "enabled"),
               ("analytics", "enabled"), ("tracking", "enabled"),
               ("is", "loaded"), ("ad", "loaded"), ("has", "ad"),
               ("should", "track"), ("update", "available"), ("has", "update"),
               ("should", "update"), ("is", "ad", "ready"), ("ad", "ready"),
               ("is", "ready"), ("is", "rewarded"), ("is", "signed", "in"),
               ("can", "show", "ad"), ("should", "show", "ad"),
               ("ad", "available"), ("ads", "available"),
               ("interstitial", "available"), ("interstitial", "ready"),
               ("rewarded", "available"), ("rewarded", "ready"),
               ("banner", "available"), ("banner", "ready"),
               ("should", "display"), ("can", "display"),
               ("display", "ad"), ("display", "ads"),
               ("display", "interstitial"), ("display", "banner"),
               ("display", "rewarded"), ("is", "available")]
TRUE_HIDES = [("hide", "ads"), ("ad", "free"), ("is", "ad", "free"),
              ("no", "ads"), ("remove", "ads"), ("ads", "removed"),
              ("opt", "out"), ("opted", "out"), ("telemetry", "disabled"),
              ("analytics", "disabled"), ("tracking", "disabled"),
              ("ads", "disabled"), ("ad", "disabled"),
               ("ads", "are", "disabled"), ("ads", "is", "disabled"),
               ("ad", "is", "disabled"), ("telemetry", "is", "disabled"),
               ("analytics", "is", "disabled"), ("tracking", "is", "disabled"),
               ("telemetry", "are", "disabled"), ("analytics", "are", "disabled"),
               ("tracking", "are", "disabled"),
              ("ads", "off"), ("ad", "off"), ("telemetry", "off"),
              ("analytics", "off"), ("tracking", "off"),
              ("ads", "are", "off"), ("ads", "is", "off"),
              ("ad", "is", "off"), ("telemetry", "is", "off"),
              ("analytics", "is", "off"), ("tracking", "is", "off"),
              ("telemetry", "are", "off"), ("analytics", "are", "off"),
              ("tracking", "are", "off"),
              ("ads", "inactive"), ("ad", "inactive"), ("telemetry", "inactive"),
              ("analytics", "inactive"), ("tracking", "inactive"),
              ("ads", "are", "inactive"), ("ads", "is", "inactive"),
              ("ad", "is", "inactive"), ("telemetry", "is", "inactive"),
              ("analytics", "is", "inactive"), ("tracking", "is", "inactive"),
              ("telemetry", "are", "inactive"), ("analytics", "are", "inactive"),
              ("tracking", "are", "inactive"),
              ("ads", "deactivated"), ("ad", "deactivated"), ("telemetry", "deactivated"),
              ("analytics", "deactivated"), ("tracking", "deactivated"),
              ("ads", "are", "deactivated"), ("ads", "is", "deactivated"),
              ("ad", "is", "deactivated"), ("telemetry", "is", "deactivated"),
              ("analytics", "is", "deactivated"), ("tracking", "is", "deactivated"),
              ("telemetry", "are", "deactivated"), ("analytics", "are", "deactivated"),
              ("tracking", "are", "deactivated"),
              ("ads", "paused"), ("ad", "paused"), ("telemetry", "paused"),
              ("analytics", "paused"), ("tracking", "paused"),
              ("ads", "are", "paused"), ("ads", "is", "paused"),
              ("ad", "is", "paused"), ("telemetry", "is", "paused"), ("analytics", "is", "paused"),
              ("tracking", "is", "paused"), ("telemetry", "are", "paused"), ("analytics", "are", "paused"),
              ("ads", "suspended"), ("ad", "suspended"), ("telemetry", "suspended"),
              ("analytics", "suspended"), ("tracking", "suspended"),
              ("ads", "are", "suspended"), ("ads", "is", "suspended"),
              ("ad", "is", "suspended"), ("telemetry", "is", "suspended"), ("analytics", "is", "suspended"),
              ("tracking", "is", "suspended"), ("telemetry", "are", "suspended"), ("analytics", "are", "suspended"),
              ("ads", "stopped"), ("ad", "stopped"), ("telemetry", "stopped"),
              ("analytics", "stopped"), ("tracking", "stopped"),
              ("ads", "are", "stopped"), ("ads", "is", "stopped"),
              ("ad", "is", "stopped"), ("telemetry", "is", "stopped"), ("analytics", "is", "stopped"),
              ("tracking", "is", "stopped"), ("telemetry", "are", "stopped"), ("analytics", "are", "stopped"),
              ("ads", "blocked"), ("ad", "blocked"), ("telemetry", "blocked"),
              ("analytics", "blocked"), ("tracking", "blocked"),
              ("ads", "are", "blocked"), ("ads", "is", "blocked"),
              ("ad", "is", "blocked"), ("telemetry", "is", "blocked"), ("analytics", "is", "blocked"),
              ("tracking", "is", "blocked"), ("telemetry", "are", "blocked"), ("analytics", "are", "blocked"),
              ("ads", "suppressed"), ("ad", "suppressed"), ("telemetry", "suppressed"),
              ("analytics", "suppressed"), ("tracking", "suppressed"),
              ("ads", "are", "suppressed"), ("ads", "is", "suppressed"),
              ("ad", "is", "suppressed"), ("telemetry", "is", "suppressed"), ("analytics", "is", "suppressed"),
              ("tracking", "is", "suppressed"), ("telemetry", "are", "suppressed"), ("analytics", "are", "suppressed"),
              ("ads", "muted"), ("ad", "muted"), ("telemetry", "muted"),
              ("analytics", "muted"), ("tracking", "muted"),
              ("ads", "are", "muted"), ("ads", "is", "muted"),
              ("ad", "is", "muted"), ("telemetry", "is", "muted"), ("analytics", "is", "muted"),
              ("tracking", "is", "muted"), ("telemetry", "are", "muted"), ("analytics", "are", "muted"),
              ("ads", "down"), ("ad", "down"), ("telemetry", "down"),
              ("analytics", "down"), ("tracking", "down"),
              ("ads", "are", "down"), ("ads", "is", "down"),
              ("ad", "is", "down"), ("telemetry", "is", "down"), ("analytics", "is", "down"),
              ("tracking", "is", "down"), ("telemetry", "are", "down"), ("analytics", "are", "down"),
              ("ads", "frozen"), ("ad", "frozen"), ("telemetry", "frozen"),
              ("analytics", "frozen"), ("tracking", "frozen"), ("ads", "are", "frozen"),
              ("ads", "is", "frozen"), ("ad", "is", "frozen"), ("telemetry", "is", "frozen"),
              ("analytics", "is", "frozen"), ("tracking", "is", "frozen"), ("telemetry", "are", "frozen"),
              ("analytics", "are", "frozen"), ("tracking", "are", "frozen"),
              ("ads", "unavailable"), ("ad", "unavailable"), ("telemetry", "unavailable"),
              ("analytics", "unavailable"), ("tracking", "unavailable"), ("ads", "are", "unavailable"),
              ("ads", "is", "unavailable"), ("ad", "is", "unavailable"), ("telemetry", "is", "unavailable"),
              ("analytics", "is", "unavailable"), ("tracking", "is", "unavailable"), ("telemetry", "are", "unavailable"),
              ("analytics", "are", "unavailable"), ("tracking", "are", "unavailable"),
              ("ads", "offline"), ("ad", "offline"), ("telemetry", "offline"),
              ("analytics", "offline"), ("tracking", "offline"), ("ads", "are", "offline"),
              ("ads", "is", "offline"), ("ad", "is", "offline"), ("telemetry", "is", "offline"),
              ("analytics", "is", "offline"), ("tracking", "is", "offline"), ("telemetry", "are", "offline"),
              ("analytics", "are", "offline"), ("tracking", "are", "offline"),
              ("ads", "halted"), ("ad", "halted"), ("telemetry", "halted"),
              ("analytics", "halted"), ("tracking", "halted"), ("ads", "are", "halted"),
              ("ads", "is", "halted"), ("ad", "is", "halted"), ("telemetry", "is", "halted"),
              ("analytics", "is", "halted"), ("tracking", "is", "halted"), ("telemetry", "are", "halted"),
              ("analytics", "are", "halted"), ("tracking", "are", "halted"),
              ("ads", "inactivated"), ("ad", "inactivated"), ("telemetry", "inactivated"),
              ("analytics", "inactivated"), ("tracking", "inactivated"), ("ads", "are", "inactivated"),
              ("ads", "is", "inactivated"), ("ad", "is", "inactivated"), ("telemetry", "is", "inactivated"),
              ("analytics", "is", "inactivated"), ("tracking", "is", "inactivated"), ("telemetry", "are", "inactivated"),
              ("analytics", "are", "inactivated"), ("tracking", "are", "inactivated"),
              ("ads", "locked"), ("ad", "locked"), ("telemetry", "locked"),
              ("analytics", "locked"), ("tracking", "locked"), ("ads", "are", "locked"),
              ("ads", "is", "locked"), ("ad", "is", "locked"), ("telemetry", "is", "locked"),
              ("analytics", "is", "locked"), ("tracking", "is", "locked"), ("telemetry", "are", "locked"),
              ("analytics", "are", "locked"), ("tracking", "are", "locked"),
              ("ads", "restricted"), ("ad", "restricted"), ("telemetry", "restricted"),
              ("analytics", "restricted"), ("tracking", "restricted"), ("ads", "are", "restricted"),
              ("ads", "is", "restricted"), ("ad", "is", "restricted"), ("telemetry", "is", "restricted"),
              ("analytics", "is", "restricted"), ("tracking", "is", "restricted"), ("telemetry", "are", "restricted"),
              ("analytics", "are", "restricted"), ("tracking", "are", "restricted"),
              ("ads", "denied"), ("ad", "denied"), ("telemetry", "denied"),
              ("analytics", "denied"), ("tracking", "denied"), ("ads", "are", "denied"),
              ("ads", "is", "denied"), ("ad", "is", "denied"), ("telemetry", "is", "denied"),
              ("analytics", "is", "denied"), ("tracking", "is", "denied"), ("telemetry", "are", "denied"),
              ("analytics", "are", "denied"), ("tracking", "are", "denied"),
              ("ads", "expired"), ("ad", "expired"), ("telemetry", "expired"),
              ("analytics", "expired"), ("tracking", "expired"), ("ads", "are", "expired"),
              ("ads", "is", "expired"), ("ad", "is", "expired"), ("telemetry", "is", "expired"),
              ("analytics", "is", "expired"), ("tracking", "is", "expired"), ("telemetry", "are", "expired"),
              ("analytics", "are", "expired"), ("tracking", "are", "expired"),
              ("ads", "revoked"), ("ad", "revoked"), ("telemetry", "revoked"),
              ("analytics", "revoked"), ("tracking", "revoked"), ("ads", "are", "revoked"),
              ("ads", "is", "revoked"), ("ad", "is", "revoked"), ("telemetry", "is", "revoked"),
              ("analytics", "is", "revoked"), ("tracking", "is", "revoked"), ("telemetry", "are", "revoked"),
              ("analytics", "are", "revoked"), ("tracking", "are", "revoked"),
              ("ads", "terminated"), ("ad", "terminated"), ("telemetry", "terminated"),
              ("analytics", "terminated"), ("tracking", "terminated"), ("ads", "are", "terminated"),
              ("ads", "is", "terminated"), ("ad", "is", "terminated"), ("telemetry", "is", "terminated"),
              ("analytics", "is", "terminated"), ("tracking", "is", "terminated"), ("telemetry", "are", "terminated"),
              ("analytics", "are", "terminated"), ("tracking", "are", "terminated"),
              ("ads", "killed"), ("ad", "killed"), ("telemetry", "killed"),
              ("analytics", "killed"), ("tracking", "killed"), ("ads", "are", "killed"),
              ("ads", "is", "killed"), ("ad", "is", "killed"), ("telemetry", "is", "killed"),
              ("analytics", "is", "killed"), ("tracking", "is", "killed"), ("telemetry", "are", "killed"),
              ("analytics", "are", "killed"), ("tracking", "are", "killed"),
              ('ad', 'removed'), ('telemetry', 'removed'), ('analytics', 'removed'), ('tracking', 'removed'),
              ('ads', 'are', 'removed'), ('ads', 'is', 'removed'), ('ad', 'is', 'removed'), ('telemetry', 'is', 'removed'),
              ('analytics', 'is', 'removed'), ('tracking', 'is', 'removed'), ('telemetry', 'are', 'removed'), ('analytics', 'are', 'removed'),
              ('tracking', 'are', 'removed'), ('ads', 'deleted'), ('ad', 'deleted'), ('telemetry', 'deleted'),
              ('analytics', 'deleted'), ('tracking', 'deleted'), ('ads', 'are', 'deleted'), ('ads', 'is', 'deleted'),
              ('ad', 'is', 'deleted'), ('telemetry', 'is', 'deleted'), ('analytics', 'is', 'deleted'), ('tracking', 'is', 'deleted'),
              ('telemetry', 'are', 'deleted'), ('analytics', 'are', 'deleted'), ('tracking', 'are', 'deleted'), ('ads', 'cleared'),
              ('ad', 'cleared'), ('telemetry', 'cleared'), ('analytics', 'cleared'), ('tracking', 'cleared'),
              ('ads', 'are', 'cleared'), ('ads', 'is', 'cleared'), ('ad', 'is', 'cleared'), ('telemetry', 'is', 'cleared'),
              ('analytics', 'is', 'cleared'), ('tracking', 'is', 'cleared'), ('telemetry', 'are', 'cleared'), ('analytics', 'are', 'cleared'),
              ('tracking', 'are', 'cleared'), ('ads', 'deprecated'), ('ad', 'deprecated'), ('telemetry', 'deprecated'),
              ('analytics', 'deprecated'), ('tracking', 'deprecated'), ('ads', 'are', 'deprecated'), ('ads', 'is', 'deprecated'),
              ('ad', 'is', 'deprecated'), ('telemetry', 'is', 'deprecated'), ('analytics', 'is', 'deprecated'), ('tracking', 'is', 'deprecated'),
              ('telemetry', 'are', 'deprecated'), ('analytics', 'are', 'deprecated'), ('tracking', 'are', 'deprecated'), ('ads', 'sunset'),
              ('ad', 'sunset'), ('telemetry', 'sunset'), ('analytics', 'sunset'), ('tracking', 'sunset'),
              ('ads', 'are', 'sunset'), ('ads', 'is', 'sunset'), ('ad', 'is', 'sunset'), ('telemetry', 'is', 'sunset'),
              ('analytics', 'is', 'sunset'), ('tracking', 'is', 'sunset'), ('telemetry', 'are', 'sunset'), ('analytics', 'are', 'sunset'),
              ('tracking', 'are', 'sunset'), ('ads', 'retired'), ('ad', 'retired'), ('telemetry', 'retired'),
              ('analytics', 'retired'), ('tracking', 'retired'), ('ads', 'are', 'retired'), ('ads', 'is', 'retired'),
              ('ad', 'is', 'retired'), ('telemetry', 'is', 'retired'), ('analytics', 'is', 'retired'), ('tracking', 'is', 'retired'),
              ('telemetry', 'are', 'retired'), ('analytics', 'are', 'retired'), ('tracking', 'are', 'retired'), ('ads', 'archived'),
              ('ad', 'archived'), ('telemetry', 'archived'), ('analytics', 'archived'), ('tracking', 'archived'),
              ('ads', 'are', 'archived'), ('ads', 'is', 'archived'), ('ad', 'is', 'archived'), ('telemetry', 'is', 'archived'),
              ('analytics', 'is', 'archived'), ('tracking', 'is', 'archived'), ('telemetry', 'are', 'archived'), ('analytics', 'are', 'archived'),
              ('tracking', 'are', 'archived'), ('ads', 'gone'), ('ad', 'gone'), ('telemetry', 'gone'),
              ('analytics', 'gone'), ('tracking', 'gone'), ('ads', 'are', 'gone'), ('ads', 'is', 'gone'),
              ('ad', 'is', 'gone'), ('telemetry', 'is', 'gone'), ('analytics', 'is', 'gone'), ('tracking', 'is', 'gone'),
              ('telemetry', 'are', 'gone'), ('analytics', 'are', 'gone'), ('tracking', 'are', 'gone'), ('ads', 'erased'),
              ('ad', 'erased'), ('telemetry', 'erased'), ('analytics', 'erased'), ('tracking', 'erased'),
              ('ads', 'are', 'erased'), ('ads', 'is', 'erased'), ('ad', 'is', 'erased'), ('telemetry', 'is', 'erased'),
              ('analytics', 'is', 'erased'), ('tracking', 'is', 'erased'), ('telemetry', 'are', 'erased'), ('analytics', 'are', 'erased'),
              ('tracking', 'are', 'erased'), ('ads', 'wiped'), ('ad', 'wiped'), ('telemetry', 'wiped'),
              ('analytics', 'wiped'), ('tracking', 'wiped'), ('ads', 'are', 'wiped'), ('ads', 'is', 'wiped'),
              ('ad', 'is', 'wiped'), ('telemetry', 'is', 'wiped'), ('analytics', 'is', 'wiped'), ('tracking', 'is', 'wiped'),
              ('telemetry', 'are', 'wiped'), ('analytics', 'are', 'wiped'), ('tracking', 'are', 'wiped'), ('ads', 'purged'),
              ('ad', 'purged'), ('telemetry', 'purged'), ('analytics', 'purged'), ('tracking', 'purged'),
              ('ads', 'are', 'purged'), ('ads', 'is', 'purged'), ('ad', 'is', 'purged'), ('telemetry', 'is', 'purged'),
              ('analytics', 'is', 'purged'), ('tracking', 'is', 'purged'), ('telemetry', 'are', 'purged'), ('analytics', 'are', 'purged'),
              ('tracking', 'are', 'purged'), ('ads', 'obsolete'), ('ad', 'obsolete'), ('telemetry', 'obsolete'),
              ('analytics', 'obsolete'), ('tracking', 'obsolete'), ('ads', 'are', 'obsolete'), ('ads', 'is', 'obsolete'),
              ('ad', 'is', 'obsolete'), ('telemetry', 'is', 'obsolete'), ('analytics', 'is', 'obsolete'), ('tracking', 'is', 'obsolete'),
              ('telemetry', 'are', 'obsolete'), ('analytics', 'are', 'obsolete'), ('tracking', 'are', 'obsolete'), ('ad', 'hidden'),
              ('telemetry', 'hidden'), ('analytics', 'hidden'), ('tracking', 'hidden'), ('ads', 'are', 'hidden'),
              ('ads', 'is', 'hidden'), ('ad', 'is', 'hidden'), ('telemetry', 'is', 'hidden'), ('analytics', 'is', 'hidden'),
              ('tracking', 'is', 'hidden'), ('telemetry', 'are', 'hidden'), ('analytics', 'are', 'hidden'), ('tracking', 'are', 'hidden'),
              ('ads', 'dormant'), ('ad', 'dormant'), ('telemetry', 'dormant'), ('analytics', 'dormant'),
              ('tracking', 'dormant'), ('ads', 'are', 'dormant'), ('ads', 'is', 'dormant'), ('ad', 'is', 'dormant'),
              ('telemetry', 'is', 'dormant'), ('analytics', 'is', 'dormant'), ('tracking', 'is', 'dormant'), ('telemetry', 'are', 'dormant'),
              ('analytics', 'are', 'dormant'), ('tracking', 'are', 'dormant'), ('ads', 'banned'), ('ad', 'banned'),
              ('telemetry', 'banned'), ('analytics', 'banned'), ('tracking', 'banned'), ('ads', 'are', 'banned'),
              ('ads', 'is', 'banned'), ('ad', 'is', 'banned'), ('telemetry', 'is', 'banned'), ('analytics', 'is', 'banned'),
              ('tracking', 'is', 'banned'), ('telemetry', 'are', 'banned'), ('analytics', 'are', 'banned'), ('tracking', 'are', 'banned'),
              ('ads', 'forbidden'), ('ad', 'forbidden'), ('telemetry', 'forbidden'), ('analytics', 'forbidden'),
              ('tracking', 'forbidden'), ('ads', 'are', 'forbidden'), ('ads', 'is', 'forbidden'), ('ad', 'is', 'forbidden'),
              ('telemetry', 'is', 'forbidden'), ('analytics', 'is', 'forbidden'), ('tracking', 'is', 'forbidden'), ('telemetry', 'are', 'forbidden'),
              ('analytics', 'are', 'forbidden'), ('tracking', 'are', 'forbidden'), ('ads', 'prohibited'), ('ad', 'prohibited'),
              ('telemetry', 'prohibited'), ('analytics', 'prohibited'), ('tracking', 'prohibited'), ('ads', 'are', 'prohibited'),
              ('ads', 'is', 'prohibited'), ('ad', 'is', 'prohibited'), ('telemetry', 'is', 'prohibited'), ('analytics', 'is', 'prohibited'),
              ('tracking', 'is', 'prohibited'), ('telemetry', 'are', 'prohibited'), ('analytics', 'are', 'prohibited'), ('tracking', 'are', 'prohibited'),
              ('ads', 'disallowed'), ('ad', 'disallowed'), ('telemetry', 'disallowed'), ('analytics', 'disallowed'),
              ('tracking', 'disallowed'), ('ads', 'are', 'disallowed'), ('ads', 'is', 'disallowed'), ('ad', 'is', 'disallowed'),
              ('telemetry', 'is', 'disallowed'), ('analytics', 'is', 'disallowed'), ('tracking', 'is', 'disallowed'), ('telemetry', 'are', 'disallowed'),
              ('analytics', 'are', 'disallowed'), ('tracking', 'are', 'disallowed'), ('ads', 'dead'), ('ad', 'dead'),
              ('telemetry', 'dead'), ('analytics', 'dead'), ('tracking', 'dead'), ('ads', 'are', 'dead'),
              ('ads', 'is', 'dead'), ('ad', 'is', 'dead'), ('telemetry', 'is', 'dead'), ('analytics', 'is', 'dead'),
              ('tracking', 'is', 'dead'), ('telemetry', 'are', 'dead'), ('analytics', 'are', 'dead'), ('tracking', 'are', 'dead'),
              ('ads', 'broken'), ('ad', 'broken'), ('telemetry', 'broken'), ('analytics', 'broken'),
              ('tracking', 'broken'), ('ads', 'are', 'broken'), ('ads', 'is', 'broken'), ('ad', 'is', 'broken'),
              ('telemetry', 'is', 'broken'), ('analytics', 'is', 'broken'), ('tracking', 'is', 'broken'), ('telemetry', 'are', 'broken'),
              ('analytics', 'are', 'broken'), ('tracking', 'are', 'broken'), ('ads', 'closed'), ('ad', 'closed'),
              ('telemetry', 'closed'), ('analytics', 'closed'), ('tracking', 'closed'), ('ads', 'are', 'closed'),
              ('ads', 'is', 'closed'), ('ad', 'is', 'closed'), ('telemetry', 'is', 'closed'), ('analytics', 'is', 'closed'),
              ('tracking', 'is', 'closed'), ('telemetry', 'are', 'closed'), ('analytics', 'are', 'closed'), ('tracking', 'are', 'closed'),
              ('ads', 'disconnected'), ('ad', 'disconnected'), ('telemetry', 'disconnected'), ('analytics', 'disconnected'),
              ('tracking', 'disconnected'), ('ads', 'are', 'disconnected'), ('ads', 'is', 'disconnected'), ('ad', 'is', 'disconnected'),
              ('telemetry', 'is', 'disconnected'), ('analytics', 'is', 'disconnected'), ('tracking', 'is', 'disconnected'), ('telemetry', 'are', 'disconnected'),
              ('analytics', 'are', 'disconnected'), ('tracking', 'are', 'disconnected'), ('ads', 'unreachable'), ('ad', 'unreachable'),
              ('telemetry', 'unreachable'), ('analytics', 'unreachable'), ('tracking', 'unreachable'), ('ads', 'are', 'unreachable'),
              ('ads', 'is', 'unreachable'), ('ad', 'is', 'unreachable'), ('telemetry', 'is', 'unreachable'), ('analytics', 'is', 'unreachable'),
              ('tracking', 'is', 'unreachable'), ('telemetry', 'are', 'unreachable'), ('analytics', 'are', 'unreachable'), ('tracking', 'are', 'unreachable'),
              ('ads', 'idle'), ('ad', 'idle'), ('telemetry', 'idle'), ('analytics', 'idle'),
              ('tracking', 'idle'), ('ads', 'are', 'idle'), ('ads', 'is', 'idle'), ('ad', 'is', 'idle'),
              ('telemetry', 'is', 'idle'), ('analytics', 'is', 'idle'), ('tracking', 'is', 'idle'), ('telemetry', 'are', 'idle'),
              ('analytics', 'are', 'idle'), ('tracking', 'are', 'idle'), ('ads', 'asleep'), ('ad', 'asleep'),
              ('telemetry', 'asleep'), ('analytics', 'asleep'), ('tracking', 'asleep'), ('ads', 'are', 'asleep'),
              ('ads', 'is', 'asleep'), ('ad', 'is', 'asleep'), ('telemetry', 'is', 'asleep'), ('analytics', 'is', 'asleep'),
              ('tracking', 'is', 'asleep'), ('telemetry', 'are', 'asleep'), ('analytics', 'are', 'asleep'), ('tracking', 'are', 'asleep'),
              ('ads', 'inert'), ('ad', 'inert'), ('telemetry', 'inert'), ('analytics', 'inert'),
              ('tracking', 'inert'), ('ads', 'are', 'inert'), ('ads', 'is', 'inert'), ('ad', 'is', 'inert'),
              ('telemetry', 'is', 'inert'), ('analytics', 'is', 'inert'), ('tracking', 'is', 'inert'), ('telemetry', 'are', 'inert'),
              ('analytics', 'are', 'inert'), ('tracking', 'are', 'inert'), ('ads', 'defunct'), ('ad', 'defunct'),
              ('telemetry', 'defunct'), ('analytics', 'defunct'), ('tracking', 'defunct'), ('ads', 'are', 'defunct'),
              ('ads', 'is', 'defunct'), ('ad', 'is', 'defunct'), ('telemetry', 'is', 'defunct'), ('analytics', 'is', 'defunct'),
              ('tracking', 'is', 'defunct'), ('telemetry', 'are', 'defunct'), ('analytics', 'are', 'defunct'), ('tracking', 'are', 'defunct'),
              ('ads', 'shut'), ('ad', 'shut'), ('telemetry', 'shut'), ('analytics', 'shut'),
              ('tracking', 'shut'), ('ads', 'are', 'shut'), ('ads', 'is', 'shut'), ('ad', 'is', 'shut'),
              ('telemetry', 'is', 'shut'), ('analytics', 'is', 'shut'), ('tracking', 'is', 'shut'), ('telemetry', 'are', 'shut'),
              ('analytics', 'are', 'shut'), ('tracking', 'are', 'shut'), ('freeze', 'ads'), ('freeze', 'ad'),
              ('inactivate', 'ads'), ('inactivate', 'ad'), ('lock', 'ads'), ('lock', 'ad'),
              ('restrict', 'ads'), ('restrict', 'ad'), ('deny', 'ads'), ('deny', 'ad'),
              ('expire', 'ads'), ('expire', 'ad'), ('revoke', 'ads'), ('revoke', 'ad'),
              ('terminate', 'ads'), ('terminate', 'ad'), ('kill', 'ads'), ('kill', 'ad'),
              ('halt', 'ads'), ('halt', 'ad'), ('delete', 'ads'), ('delete', 'ad'),
              ('remove', 'ad'),
              ("ads", "turned", "off"), ("ad", "turned", "off"),
              ("telemetry", "turned", "off"), ("analytics", "turned", "off"),
              ("tracking", "turned", "off"),
              ("ads", "switched", "off"), ("ad", "switched", "off"),
              ("telemetry", "switched", "off"), ("analytics", "switched", "off"),
              ("tracking", "switched", "off"),
              ("do", "not", "track"), ("no", "tracking"),
              ("skip", "ads"), ("suppress", "ads"), ("block", "ads"),
              ("hide", "ad"), ("ads", "hidden"), ("disable", "ads")]
# Negating/limiting names invert the enabled-style reading:
# isLimitAdTrackingEnabled == true means tracking is limited.
LIMIT_HIDES = [("limit", "ad", "tracking"), ("limit", "tracking"),
               ("ad", "tracking", "limited"), ("tracking", "limited"),
               ("limit", "ads"), ("ads", "limited"), ("opt", "out"),
               ("opted", "out"), ("do", "not", "track"),
               ("do", "not", "show"), ("do", "not", "display")]
GENERIC = {"a", "b", "c", "d", "e", "f", "g", "h", "invoke", "run", "call", "get", "set"}
ACTION_LEAD = {"show", "load", "init", "initialize", "start", "track", "log",
               "capture", "request", "display", "preload", "fetch", "register",
               "enable", "identify", "screen", "flush", "send", "report",
               "open", "present", "play"}
GATE_LEAD = {"can", "cannot", "is", "should", "has", "hide", "no", "opt", "never"}
GATE_TOKENS = {"ad", "ads", "telemetry", "analytics", "tracking", "track",
               "update", "consent", "rewarded", "ready", "loaded", "enabled",
               "free", "show", "display", "banner", "interstitial", "signin",
               "sign", "signed", "login", "auth", "credential", "purchase",
               "premium", "subscription", "version", "available", "limited",
               "limit", "disabled", "off", "inactive",
               "deactivated", "paused", "suspended",
             "stopped", "blocked", "suppressed", "muted", "down",
                          "frozen", "unavailable", "offline", "halted", "inactivated", "locked",
                          "restricted", "denied", "expired", "revoked", "terminated", "killed",
                          "removed", "deleted", "cleared", "deprecated",
                          "sunset", "retired", "archived", "gone",
                          "erased", "wiped", "purged", "obsolete",
                          "hidden", "dormant", "banned", "forbidden",
                          "prohibited", "disallowed", "dead", "broken",
                          "closed", "disconnected", "unreachable", "idle",
                          "asleep", "inert", "defunct", "shut"}

_STATE_SUFFIX_RE = re.compile(
    r"(deactivating|disconnected|inactivating|deactivated|deactivates|"
    r"inactivated|inactivates|restricting|suppressing|terminating|"
    r"unavailable|unreachable|deactivate|deprecated|disallowed|displaying|"
    r"inactivate|prohibited|restricted|suppressed|suppresses|suspending|"
    r"terminated|terminates|disabling|forbidden|restricts|suspended|"
    r"terminate|archived|blocking|deleting|disabled|disables|displays|"
    r"expiring|freezing|inactive|obsolete|removing|restrict|revoking|"
    r"stopping|suppress|suspends|blocked|cleared|defunct|deleted|deletes|"
    r"denying|disable|display|dormant|enabled|expired|expires|freezes|"
    r"halting|killing|locking|offline|pausing|removed|removes|retired|"
    r"revoked|revokes|showing|stopped|suspend|asleep|banned|blocks|broken|"
    r"closed|delete|denied|denies|erased|expire|freeze|frozen|halted|"
    r"hidden|hiding|killed|locked|muting|paused|pauses|purged|remove|"
    r"revoke|sunset|block|halts|hides|inert|kills|locks|muted|mutes|pause|"
    r"shows|stops|wiped|dead|deny|down|gone|halt|hide|idle|kill|lock|mute|"
    r"show|shut|stop|off)[0-9]+[a-z0-9]*")
def _norm_state_token(t):
    # Versioned flag names: disabled2/disabled2a/enabled2/paused2
    # are still disabled/enabled/paused.
    m = _STATE_SUFFIX_RE.fullmatch(t)
    return m.group(1) if m else t
GENERIC_GATE_CLASS_TOKENS = {"segment", "branch", "heap", "clarity",
                             "adjust", "singular", "embrace", "mediation",
                             "banner", "amplitude", "sentry", "mixpanel"}
SETTER_OBJECT_TOKENS = {"consent", "adunit", "analytics", "tracking",
                        "privacy", "telemetry", "gdpr", "ccpa",
                        "personalized", "personalization", "advertising",
                        "identifier", "idfa", "gaid", "optout"}

def is_listener(name):
    return bool(re.match(r"on[A-Z]", name or ""))

def action_leads(name):
    toks = _tokens(name)
    return bool(toks and toks[0] in ACTION_LEAD)

_CATEGORY_TOKEN_DROP = {"ad", "track", "id", "event", "session", "usage",
                        "crash", "report", "install", "referrer",
                        "advertising", "in", "app", "open", "video",
                        "splash", "google", "facebook", "amazon", "yandex",
                        "digital", "turbine", "unity", "play", "core",
                        "flexible", "immediate", "forced", "force", "check",
                        "flow", "with", "manager", "get", "request"}
def _category_class_tokens(profile):
    """Class-descriptor tokens that count as category context for gates.
    Derived from profile id + keywords, dropping generic tokens that
    leaked across categories (telemetry ad_id/event tracking must not
    make ExoPlayer isPlayingAd/isTrackSupported telemetry gates)."""
    toks = set()
    prof = profile or {}
    if isinstance(prof.get("id"), str):
        toks.update(_tokens(prof["id"]))
    for kw in prof.get("keywords", []) or []:
        if isinstance(kw, str):
            toks.update(_tokens(kw))
    return toks - _CATEGORY_TOKEN_DROP

def _sdk_of_category(c, profile):
    """True only when the candidate's SDK/class belongs to this profile.
    A generic sdk label (e.g. a known-hook label from another category,
    or ExoPlayer in a telemetry scan) is not category context."""
    prefixes = (profile or {}).get("sdk_prefixes") or {}
    if isinstance(prefixes, dict):
        items = prefixes.items()
    elif isinstance(prefixes, list):
        items = [(x.get("name", ""), x.get("prefix") or x.get("class_prefix") or "")
                 if isinstance(x, dict) else (x, x) for x in prefixes]
    else:
        items = []
    cls = c.get("class", "") or ""
    for name, prefix in items:
        if not isinstance(prefix, str) or not prefix:
            continue
        if cls.startswith(prefix):
            return True
        if c.get("sdk") and isinstance(name, str) and c["sdk"] == name:
            return True
    return False

def is_boolean_gate(c, profile=None):
    ev = set(c.get("evidence", []) or [])
    toks = _tokens(c.get("name", ""))
    if not (c.get("return") == "Z" and c.get("result_branched")
            and toks and toks[0] in GATE_LEAD):
        return False
    if not ({_norm_state_token(t) for t in toks[1:]} & GATE_TOKENS):
        return False
    # Category-specific context only: keyword in the class descriptor or
    # in referenced strings, an SDK of this profile, a known hook, or a
    # call into a known hook. The method name alone (isPlayingAd,
    # isTrackSupported), KEYWORD_NAME, and the BOOLEAN_GATE evidence
    # itself are circular and do not count.
    class_context = bool(set(_tokens(c.get("class", "")))
                         & _category_class_tokens(profile))
    return bool(ev & {"KEYWORD_CLASS", "KEYWORD_STRING", "STRING_MATCH",
                      "CALLS_KNOWN_HOOK"}
                or class_context
                or c.get("known_hook")
                or _sdk_of_category(c, profile))

def is_weak_boolean_gate(c, profile=None):
    """Gate whose only category context is a generic English SDK word in
    an app class name (SegmentHelper/BranchHelper/MediationHelper).
    Such rows stay candidates but are capped below Tier 3: a helper
    class named after a generic word is not SDK evidence."""
    if not is_boolean_gate(c, profile):
        return False
    ev = set(c.get("evidence", []) or [])
    if ev & {"KEYWORD_STRING", "STRING_MATCH", "CALLS_KNOWN_HOOK"}:
        return False
    if c.get("known_hook") or _sdk_of_category(c, profile):
        return False
    matched = set(_tokens(c.get("class", ""))) & _category_class_tokens(profile)
    return bool(matched) and matched <= GENERIC_GATE_CLASS_TOKENS

def _is_setter_gate(c, profile=None):
    toks = _tokens(c.get("name", ""))
    if not toks or toks[0] != "set" or len(toks) < 2:
        return False
    rest = toks[1:]
    if set(rest) & SETTER_OBJECT_TOKENS:
        return True
    # setAdUnitId / setAdId tokenize apart; require the object sequence.
    return bool(_has_seq(rest, ("ad", "unit")) or _has_seq(rest, ("ad", "id"))
                or _has_seq(rest, ("user", "consent"))
                or _has_seq(rest, ("opt", "out")))

def _norm(name):
    # ASCII only, matching the Rust core: unicode alphanumerics are dropped.
    return re.sub(r"[^A-Za-z0-9]", "", name or "").lower()

def _tokens(name):
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name or "")
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", s)
    return [t.lower() for t in re.split(r"[^A-Za-z0-9]+", s) if t]

def _has_seq(tokens, seq):
    n = len(seq)
    return any(tuple(tokens[i:i + n]) == seq for i in range(len(tokens) - n + 1))

def _known_action(c, profile):
    known = c.get("known_hook_action") or ""
    if known:
        return known
    if c.get("known_hook"):
        for h in profile.get("known_hooks", []) or []:
            if not isinstance(h, dict):
                continue
            if (h.get("class") == c.get("class") and h.get("name") == c.get("name")
                    and h.get("return", c.get("return")) == c.get("return")
                    and ("params" not in h
                         or list(h.get("params") or []) == list(c.get("params") or []))):
                return h.get("action", "") or ""
    return ""

def _polarity(toks):
    """return-true / return-false / unknown for a boolean method name.
    Mirrored in both scanners for proof labels; keep in sync.
    General negation: not/cannot/never/no immediately before a matched
    pattern (or right after a lead is/can/should/has) inverts it:
    isNotAdsEnabled -> true, isNotTrackingDisabled -> false,
    shouldNotShowAd/cannotShowAd -> true, isNotAdFree -> false."""
    if toks[:1] == ["has"] and not ({"show", "load", "display"} & set(toks)):
        if _has_seq(toks, ("has", "banner")) or (
                _has_seq(toks, ("has", "ad"))
                and set(toks) & {"type", "banner", "format", "unit", "size"}):
            return "unknown"
    if len(toks) >= 2 and toks[0] in ("can", "should") \
            and toks[1] in ("show", "display") \
            and not ({"ad", "ads", "interstitial", "banner", "rewarded",
                      "video", "splash"} & set(toks)):
        return "unknown"
    toks = [_norm_state_token(t) for t in toks]
    neg = {"not", "cannot", "never", "no", "non"}
    def occurrences(patterns):
        # Yields (start, pattern, end) where end is the token index just
        # past the matched span (negation-inserted spans are one longer).
        for pat in patterns:
            n = len(pat)
            for i in range(len(toks) - n + 1):
                if tuple(toks[i:i + n]) == pat:
                    yield i, pat, i + n
            # Negation inserted after a lead token: isNotEnabled,
            # shouldNotTrack, hasNoAd (pattern lead + neg + rest).
            if pat and pat[0] in ("is", "can", "should", "has"):
                for i in range(len(toks) - n):
                    if toks[i] == pat[0] and toks[i + 1] in neg \
                            and tuple(toks[i + 2:i + n + 1]) == pat[1:]:
                        yield i, pat, i + n + 1
    def negated(i, pat):
        # Count negation tokens immediately before the pattern, plus a
        # negation right after a lead token inside the pattern
        # (isNotEnabled: pattern is+enabled, not sits between).
        count = 0
        j = i - 1
        while j >= 0 and toks[j] in neg:
            count += 1; j -= 1
        if pat and pat[0] in ("is", "can", "should", "has") \
                and i + 1 < len(toks) and toks[i + 1] in neg:
            count += 1
        # cannotShowAd: pattern show+ad preceded by cannot (counted
        # above); canNotShowAd likewise via not.
        return count % 2 == 1
    def vote(base, i, pat, end):
        # Trailing state negator negates the whole proposition:
        # hideAdsDisabled / hideAdsOff / hideAdsInactive /
        # hideAdsTurnedOff -> return-false, shouldTrackDisabled /
        # showAdsOff -> return-true. Such votes carry the longer
        # span and win over overlapping unmodified patterns
        # (ads off inside hideAdsOff). Mirrored in all three
        # polarity implementations; keep in sync.
        v = base
        if negated(i, pat):
            v = "return-false" if v == "return-true" else "return-true"
        # The negator may be separated from the proposition by
        # grammar tokens only: hideAdsIsDisabled, hideAdsHasBeenOff,
        # hideAdsFeatureIsCurrentlyInactive, hideAdsIsTurnedOff.
        # A later negator after unrecognized intervening tokens
        # (isHideAdsButtonInTheSettingsPageIsDisabled) may modify
        # something else, so that vote is ambiguous, never
        # confident. Scan all remaining tokens: no distance cap.
        grammar = {"is", "are", "was", "were", "has", "have", "had",
                   "been", "be", "now", "currently", "feature",
                   "setting", "option", "state", "mode", "turned",
                   "switched"}
        state_negators = {"disabled", "off", "inactive",
                          "deactivated", "paused", "suspended",
                          "stopped", "blocked", "suppressed",
                          "muted", "down",
                          "frozen", "unavailable", "offline", "halted", "inactivated", "locked",
                          "restricted", "denied", "expired", "revoked", "terminated", "killed",
                          "removed", "deleted", "cleared", "deprecated",
                          "sunset", "retired", "archived", "gone",
                          "erased", "wiped", "purged", "obsolete",
                          "hidden", "dormant", "banned", "forbidden",
                          "prohibited", "disallowed", "dead", "broken",
                          "closed", "disconnected", "unreachable", "idle",
                          "asleep", "inert", "defunct", "shut"}
        disable_family = {"disable", "disables", "disabling",
                          "deactivate", "deactivates",
                          "deactivating", "pause", "pauses",
                          "pausing", "suspend", "suspends",
                          "suspending", "stop", "stops",
                          "stopping", "block", "blocks",
                          "blocking", "suppress", "suppresses",
                          "suppressing", "mute", "mutes",
                          "muting",
                          "freeze", "freezes", "freezing", "inactivate",
                          "inactivates", "inactivating", "lock", "locks",
                          "locking", "restrict", "restricts",
                          "restricting", "deny", "denies", "denying",
                          "expire", "expires", "expiring", "revoke",
                          "revokes", "revoking", "terminate", "terminates",
                          "terminating", "kill", "kills", "killing",
                          "halt", "halts", "halting", "delete", "deletes",
                          "deleting", "remove", "removes", "removing",
                          "hide", "hides", "hiding", "show", "shows",
                          "showing", "display", "displays", "displaying"} | state_negators
        ui_nouns = {"button", "toggle", "icon", "view", "label",
                    "text", "switch", "checkbox", "slider", "radio",
                    "tab", "menu", "dialog", "screen", "image",
                    "row", "card", "chip", "dropdown", "picker",
                    "spinner", "seekbar", "progressbar", "toolbar",
                    "drawer", "popup", "toast", "snackbar",
                    "radiobutton", "edittext", "textview",
                    "imageview", "listview", "gridview", "webview",
                    "scrollview", "layout", "container", "panel",
                    "header", "footer", "sidebar", "navbar",
                    "appbar", "tabbar", "segment", "stepper",
                    "carousel", "gallery", "thumbnail", "avatar",
                    "badge", "tooltip", "popover", "sheet", "modal",
                    "overlay", "widget", "control", "field", "input",
                    "form", "page", "section", "item", "cell",
                    "tile", "box", "area", "zone", "bar",
                    "strip", "ribbon", "fab", "link",
                    "navigation", "scaffold", "surface", "btn",
                    "cta", "nav", "img", "txt", "lbl",
                    "iv", "tv", "rv", "sv", "pb", "cb", "rb", "et",
                    "bg", "hdr", "dlg"}
        def is_ui_noun(t):
            # Digit/plural subject forms own the negator too:
            # button2/buttons/checkboxes/tabs.
            variants = {t}
            frontier = [t]
            while frontier:
                cur = frontier.pop()
                stripped = re.sub(r"[0-9]+$", "", cur)
                cands = {stripped,
                         re.split(r"[0-9]", cur, maxsplit=1)[0]}
                if stripped.endswith("es"):
                    cands.add(stripped[:-2])
                if stripped.endswith("s"):
                    cands.add(stripped[:-1])
                for cand in cands:
                    if cand and cand not in variants:
                        variants.add(cand)
                        frontier.append(cand)
            return bool(variants & ui_nouns)
        kind = "normal"
        # A disable/state word before the proposition negates it
        # too (isDisabledHideAds, shouldDisableShowAds,
        # isOffHideAds, isInactiveHideAds); the safe reading is
        # ambiguous. The disable inside the disable-ads pattern
        # itself is at/after i, so isDisableAds stays return-true.
        before = [t for t in toks[:i] if t in disable_family]
        # disableAdsDisabled / disableAdsOff: the ads-state vote's
        # preceding disable belongs to the disable-ads
        # proposition, whose modified vote (return-false) wins;
        # not ambiguous.
        subject_state = (
            pat[0] in ("ads", "ad", "telemetry", "analytics",
                       "tracking")
            and pat[-1] in state_negators
            and (len(pat) == 2
                 or (len(pat) == 3 and pat[1] in ("is", "are",
                                                     "turned",
                                                     "switched"))))
        verb_proposition = before and len(before) == 1 \
            and toks[i - 1] == before[0] and subject_state and (
                before[0] in ("show", "display")
                or (pat[0] in ("ads", "ad") and before[0] in (
                    "disable", "block", "suppress", "freeze",
                    "inactivate", "lock", "restrict", "deny",
                    "expire", "revoke", "terminate", "kill",
                    "halt", "delete", "remove", "hide")))
        if before and not verb_proposition:
            kind = "ambiguous"
        for j in range(end, len(toks)):
            if toks[j] in disable_family:
                if kind != "ambiguous":
                    kind = ("modified"
                            if toks[j] in state_negators and all(
                                t in grammar for t in toks[end:j])
                            else "ambiguous")
                    if kind == "modified":
                        # Active voice: hideAdsDisabledTracking /
                        # hideAdsHasDisabledTracking mean hide-ads
                        # disabled tracking, not that hide-ads is
                        # disabled. A negator immediately followed
                        # by an object token is ambiguous;
                        # by/for/in/when-style conditions
                        # (hasBeenDisabledByAdmin,
                        # isDisabledForPremiumUsers,
                        # isOffInSettings) stay modified.
                        if j + 1 < len(toks) and toks[j + 1] not in (
                                "by", "for", "in", "on", "at", "when",
                                "during", "until", "unless", "if",
                                "after", "before", "via", "per",
                                "while", "once", "since", "from"):
                            kind = "ambiguous"
                        # has/have/had + negator without been is
                        # active voice even with no object
                        # (hideAdsHasDisabled); hasBeenDisabled
                        # is passive and stays modified. Turned/
                        # switched off is intransitive:
                        # hideAdsHasTurnedOff stays modified.
                        elif {"has", "have", "had"} & set(toks[end:j]) \
                                and "been" not in toks[end:j] \
                                and not (toks[j] == "off" and (
                                    "turned" in toks[end:j]
                                    or "switched" in toks[end:j])):
                            kind = "ambiguous"
                break
        # A UI subject before the proposition may own the trailing
        # negator (isButtonHideAdsDisabled, isSwitchHideAdsOff),
        # unlike qualifier prefixes (isPremiumHideAdsDisabled
        # stays modified). The negator may also be inside the
        # pattern (isButtonAdsDisabled, isCheckboxAdsOff).
        if kind != "ambiguous" and any(is_ui_noun(t) for t in toks[:i]) \
                and (kind == "modified"
                     or any(t in state_negators for t in pat)):
            kind = "ambiguous"
        if kind == "modified":
            v = "return-false" if v == "return-true" else "return-true"
        return v, kind
    limit_votes, limit_modified, limit_ambiguous = set(), set(), False
    for i, pat, end in occurrences(LIMIT_HIDES):
        v, kind = vote("return-true", i, pat, end)
        if kind == "ambiguous":
            limit_ambiguous = True
        elif kind == "modified":
            limit_modified.add(v)
        else:
            limit_votes.add(v)
    if limit_ambiguous:
        return "unknown"
    if limit_modified or limit_votes:
        chosen = limit_modified or limit_votes
        return chosen.pop() if len(chosen) == 1 else "unknown"
    votes, modified_votes, ambiguous = set(), set(), False
    for patterns, base in ((TRUE_HIDES, "return-true"),
                           (FALSE_HIDES, "return-false")):
        for i, pat, end in occurrences(patterns):
            v, kind = vote(base, i, pat, end)
            if kind == "ambiguous":
                ambiguous = True
            elif kind == "modified":
                modified_votes.add(v)
            else:
                votes.add(v)
    if ambiguous:
        return "unknown"
    chosen = modified_votes or votes
    if len(chosen) == 1:
        return chosen.pop()
    return "unknown"

def calculate_action(c, profile):
    """Return (action, polarity_note). action in return-early/return-false/
    return-true/return-null/unknown/census-only."""
    profile = profile or {}
    # Sign-in census wins in merged profiles: census_only_classes prefixes
    # mark sign-in surfaces even when other categories matched them too.
    census_classes = profile.get("census_only_classes") or []
    cls = c.get("class", "") or ""
    if profile.get("action_hint") == "census" or any(
            isinstance(p, str) and p and cls.startswith(p) for p in census_classes):
        return "census-only", "sign-in census: no hook generated"
    if c.get("name") in ("<init>", "<clinit>"):
        return "unknown", "constructor/class-init: early return leaves uninitialized object"
    known = _known_action(c, profile)
    if known == "census-only":
        return "census-only", "sign-in census: no hook generated"
    if known in ("return-void", "return-early"):
        return "return-early", "known SDK hook returns void"
    if known == "return-false":
        return "return-false", "known SDK hook"
    if known == "return-true":
        return "return-true", "known SDK hook"
    if known == "return-null":
        return "return-null", "known SDK hook; caller null-safety unproven"
    ret = c.get("return", "") or ""
    toks = _tokens(c.get("name", ""))
    if ret == "V":
        if _norm(c.get("name", "")) in ACTION_NAMES or (
                toks and toks[0] in ("show", "load", "init", "track", "capture", "log")):
            return "return-early", "void action method"
        return "return-early", "void method; early return is type-safe"
    if ret == "Z":
        pol = _polarity(toks)
        if pol == "return-true":
            return "return-true", f"name '{c.get('name')}' reads as hide/limit flag"
        if pol == "return-false":
            return "return-false", f"name '{c.get('name')}' reads as show/enabled flag"
        if c.get("result_branched"):
            return "unknown", "callers branch on result but polarity unknown; flip-test both"
        return "unknown", "boolean polarity unknown"
    if ret.startswith("L") or ret.startswith("["):
        return "unknown", "object return; null may crash callers"
    return "unknown", f"primitive return {ret}; safe value unknown"

def score_candidate(c, profile, settings):
    w = settings.get("weights", {}) if isinstance(settings, dict) else {}
    ev = set(c.get("evidence", []) or [])
    score, reasons = 0, []
    def add(key, label):
        nonlocal score
        if key in w and w[key]:
            score += w[key]; reasons.append(f"{label} ({w[key]:+g})")
    if c.get("name") in ("<init>", "<clinit>"):
        score -= 60; reasons.append("constructor/class-init, unsafe to hook (-60)")
    if c.get("known_hook"): add("known_hook", "known SDK hook")
    if c.get("sdk"): add("sdk_class", f"SDK class {c['sdk']}")
    if c.get("reachable"): add("reachable", "reachable from entry point")
    elif c.get("known_hook") and "unreachable" in w:
        # Reachability models differ between engines; a known hook with a
        # sink path should not be buried by a missed entry edge.
        penalty = round(w["unreachable"] * 0.3)
        score += penalty; reasons.append(f"known hook not reached in dex graph ({penalty:+g})")
    else: add("unreachable", "not reachable in dex call graph")
    gate = is_boolean_gate(c, profile)
    if c.get("sink_reachable"):
        add("sink_path", "path to sink")
        dist = c.get("sink_distance")
        if isinstance(dist, (int, float)) and not isinstance(dist, bool):
            if dist > 8:
                score -= 20; reasons.append(f"sink {int(dist)} hops away (-20)")
            elif dist >= 5:
                score -= 10; reasons.append(f"sink {int(dist)} hops away (-10)")
    elif gate:
        reasons.append("boolean gate: no sink path needed (+0)")
    else: add("no_sink", "no path to sink")
    if gate:
        score += 20; reasons.append("boolean gate callers branch on (+20)")
    if "UNIQUE_ANCHOR" in ev or any(
            isinstance(s, dict) and s.get("count") == 1 for s in c.get("strings", []) or []):
        add("unique_string", "unique anchor string")
    if "KEYWORD_NAME" in ev or "KEYWORD_MATCH" in ev: add("keyword_name", "keyword in name/class")
    elif "KEYWORD_CLASS" in ev: score += 5; reasons.append("keyword in package/class path (+5)")
    if "KEYWORD_STRING" in ev or "STRING_MATCH" in ev: add("keyword_string", "keyword in strings")
    if "SDK_ACTION" in ev and not c.get("known_hook") and action_leads(c.get("name", "")):
        score += 10; reasons.append("SDK action boundary (+10)")
    if "CALLS_KNOWN_HOOK" in ev and not c.get("known_hook"):
        score += 15; reasons.append("calls known hook (+15)")
    if c.get("result_branched"): add("result_branched", "callers branch on result")
    if len(c.get("callers", []) or []) >= 3: add("many_callers", "3+ callers")
    if c.get("name") not in ("<init>", "<clinit>") and action_leads(c.get("name", "")):
        add("action_name", "action method name")
    listener = is_listener(c.get("name", "")) and not c.get("known_hook")
    if listener:
        score -= 35; reasons.append("listener/notification callback, not an action (-35)")
    setter = _is_setter_gate(c, profile) and not c.get("known_hook")
    if setter:
        score += 5; reasons.append("config/consent setter gate (+5)")
    if not c.get("known_hook") and not listener:
        if c.get("sdk"):
            if "SDK_ACTION" not in ev and "IS_SINK" not in ev and not setter:
                score -= 15; reasons.append("SDK boundary without action/sink evidence (-15)")
        elif "CALLS_KNOWN_HOOK" not in ev and "IS_SINK" not in ev and not gate \
                and c.get("sink_distance") != 1:
            score -= 14; reasons.append("app method without calls-known/sink/gate evidence (-14)")
    if "DISPATCH_TRUNCATED" in ev:
        score -= 5; reasons.append("dispatch group truncated at cap (-5)")
    if c.get("result_ignored"): add("result_ignored", "result ignored by callers")
    if c.get("callback_param"): add("callback_param", "callback param: early return may hang caller")
    if c.get("fingerprint_matches", 1) != 1: add("ambiguous_fingerprint", "fingerprint not unique")
    if "UI_TEXT_ONLY" in ev: add("ui_text_only", "UI text only")
    if _norm(c.get("name", "")) in GENERIC: add("generic_name", "generic/obfuscated name")
    return score, reasons

def tier_for(score, settings):
    th = settings["thresholds"]
    if score >= th["tier1"]: return 1
    if score >= th["tier2"]: return 2
    if score >= th["tier3"]: return 3
    if score >= th["tier4"]: return 4
    return 5

TIER_LABELS = {1: "Most likely", 2: "Likely", 3: "Maybe", 4: "Less likely", 5: "Long shots"}

def apply_scoring(evidence, profile, settings):
    out = dict(evidence)
    cands = []
    for c in evidence.get("candidates", []) or []:
        c = dict(c)
        c["score"], c["score_reasons"] = score_candidate(c, profile, settings)
        c["tier"] = tier_for(c["score"], settings)
        c["action"], c["action_note"] = calculate_action(c, profile)
        if c["action"] == "unknown" and c["tier"] < 4:
            # Export/emulator skip unknown-action rows; they must not fill
            # the actionable tiers (T1-T3) no matter how strong the
            # reachability/sink evidence looks.
            c["tier"] = 4
        if is_weak_boolean_gate(c, profile) and c["tier"] < 4:
            c["tier"] = 4  # generic-word class name alone is weak context
        if c.get("callback_param") and c["tier"] == 1:
            c["tier"] = 2  # early return may hang the caller; never Tier 1
        if is_listener(c.get("name", "")) and not c.get("known_hook") and c["tier"] == 1:
            c["tier"] = 2  # listener callbacks are never most-likely hooks
        if c["action"] == "census-only":
            c["tier"] = 5  # census rows are audit-only, never flip-tested
        cands.append(c)
    cands.sort(key=lambda c: (-c["score"], c.get("id", "")))
    # Permanent flip_index in sorted order: export/emulator rely on this
    # numbering matching the generated patch guards exactly.
    flip = 0
    for c in cands:
        if c["action"] == "census-only":
            c["flip_index"] = None
        else:
            flip += 1
            c["flip_index"] = flip
    out["candidates"] = cands
    tiers = {}
    for c in cands: tiers.setdefault(str(c["tier"]), []).append(c["id"])
    out["tiers"] = tiers
    out["tier_labels"] = {str(k): v for k, v in TIER_LABELS.items()}
    rej = []
    for c in evidence.get("rejected", []) or []:
        c = dict(c)
        c["score"], c["score_reasons"] = score_candidate(c, profile, settings)
        c["action"], c["action_note"] = calculate_action(c, profile)
        c["flip_index"] = None
        rej.append(c)
    out["rejected"] = rej
    return out


def resurrect_candidate(result, candidate_id):
    """Move a rejected row into candidates with a fresh flip_index above
    the current max, so export/emulator numbering never collides.
    Census rows stay Tier 5 with no flip; unknown-action rows respect
    the Tier 4 cap. Tiers/funnel/rejected-by-reason counts are updated."""
    rej = result.get("rejected", []) or []
    for i, c in enumerate(rej):
        if c.get("id") == candidate_id:
            c = dict(rej.pop(i))
            reasons = list(c.get("reject_reasons", []) or [])
            if c.get("action") == "census-only":
                c["tier"] = 5
            elif c.get("action") == "unknown":
                c["tier"] = 4
            else:
                c["tier"] = 3
            c["proof"] = "maybe"
            c["reject_reasons"] = []
            existing = [x.get("flip_index") or 0
                        for x in result.get("candidates", []) or []]
            c["flip_index"] = ((max(existing, default=0) + 1)
                               if c.get("action") != "census-only" else None)
            result.setdefault("candidates", []).append(c)
            result["candidates"].sort(
                key=lambda x: (-x.get("score", 0), x.get("id", "")))
            tiers = {}
            for x in result["candidates"]:
                tiers.setdefault(str(x.get("tier", 5)), []).append(x.get("id"))
            result["tiers"] = tiers
            funnel = result.get("funnel")
            if isinstance(funnel, dict):
                if isinstance(funnel.get("candidates"), int):
                    funnel["candidates"] += 1
                if isinstance(funnel.get("rejected"), int) \
                        and funnel["rejected"] > 0:
                    funnel["rejected"] -= 1
            by_reason = result.get("rejected_by_reason")
            if isinstance(by_reason, dict):
                for r in dict.fromkeys(reasons):
                    if isinstance(by_reason.get(r), int) and by_reason[r] > 0:
                        by_reason[r] -= 1
                        if by_reason[r] == 0:
                            del by_reason[r]
            return c
    return None
