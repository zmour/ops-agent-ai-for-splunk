# encoding = utf-8
# Always put this line at the beginning of this file
import import_declare_test

import os
import sys

from splunktaucclib.alert_actions_base import ModularAlertBase
import opsagent_ai_action

class AlertActionWorkerops_agent_ai_google_chat(ModularAlertBase):

    def __init__(self, ta_name, alert_name):
        super(AlertActionWorkerops_agent_ai_google_chat, self).__init__(ta_name, alert_name)

    def validate_params(self):
        # Required parameters are checked by opsagent_ai_action, which also reads them back from the saved
        # alert when the payload lacks them.
        return True

    def process_event(self, *args, **kwargs):
        status = 0
        try:
            if not self.validate_params():
                return 3
            status = opsagent_ai_action.process_event(self, *args, **kwargs)
        except Exception as e:
            msg = "Unexpected error: {}."
            if str(e):
                self.log_error(msg.format(str(e)))
            else:
                import traceback
                self.log_error(msg.format(traceback.format_exc()))
            return 5
        return status

if __name__ == "__main__":
    exitcode = AlertActionWorkerops_agent_ai_google_chat("TA-ops_agent_ai_for_splunk", "ops_agent_ai_google_chat").run(sys.argv)
    sys.exit(exitcode)
