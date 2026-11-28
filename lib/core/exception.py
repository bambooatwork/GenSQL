#!/usr/bin/env python

"""
Copyright (c) 2006-2026 sqlmap developers (https://sqlmap.org)
See the file 'LICENSE' for copying permission
"""

class GensqlBaseException(Exception):
    pass

class GensqlCompressionException(GensqlBaseException):
    pass

class GensqlConnectionException(GensqlBaseException):
    pass

class GensqlDataException(GensqlBaseException):
    pass

class GensqlFilePathException(GensqlBaseException):
    pass

class GensqlGenericException(GensqlBaseException):
    pass

class GensqlInstallationException(GensqlBaseException):
    pass

class GensqlMissingDependence(GensqlBaseException):
    pass

class GensqlMissingMandatoryOptionException(GensqlBaseException):
    pass

class GensqlMissingPrivileges(GensqlBaseException):
    pass

class GensqlNoneDataException(GensqlBaseException):
    pass

class GensqlNotVulnerableException(GensqlBaseException):
    pass

class GensqlSilentQuitException(GensqlBaseException):
    pass

class GensqlUserQuitException(GensqlBaseException):
    pass

class GensqlShellQuitException(GensqlBaseException):
    pass

class GensqlSkipTargetException(GensqlBaseException):
    pass

class GensqlSyntaxException(GensqlBaseException):
    pass

class GensqlSystemException(GensqlBaseException):
    pass

class GensqlThreadException(GensqlBaseException):
    pass

class GensqlTokenException(GensqlBaseException):
    pass

class GensqlUndefinedMethod(GensqlBaseException):
    pass

class GensqlUnsupportedDBMSException(GensqlBaseException):
    pass

class GensqlUnsupportedFeatureException(GensqlBaseException):
    pass

class GensqlValueException(GensqlBaseException):
    pass
