
import import_declare_test

from splunktaucclib.rest_handler.endpoint import (
    field,
    validator,
    RestModel,
    SingleModel,
)
from splunktaucclib.rest_handler import admin_external, util
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler
import logging


util.remove_http_proxy_env_vars()


special_fields = [
    field.RestField(
        'name',
        required=True,
        encrypted=False,
        default=None,
        validator=validator.AllOf(
            validator.Pattern(
                regex=r"""^[a-zA-Z]\w*$""", 
            ), 
            validator.String(
                max_len=100, 
                min_len=1, 
            )
        )
    )
]

fields = [
    field.RestField(
        'provider',
        required=True,
        encrypted=False,
        default='anthropic',
        validator=None
    ), 
    field.RestField(
        'model',
        required=True,
        encrypted=False,
        default=None,
        validator=None
    ), 
    field.RestField(
        'base_url',
        required=False,
        encrypted=False,
        default=None,
        validator=validator.Pattern(
            regex=r"""^https://\S+$""", 
        )
    ), 
    field.RestField(
        'api_key',
        required=False,
        encrypted=True,
        default=None,
        validator=None
    ), 
    field.RestField(
        'region',
        required=False,
        encrypted=False,
        default='us-east-1',
        validator=None
    )
]
model = RestModel(fields, name=None, special_fields=special_fields)


endpoint = SingleModel(
    'ta_ops_agent_ai_account',
    model,
    config_name='account',
    need_reload=False,
)


if __name__ == '__main__':
    logging.getLogger().addHandler(logging.NullHandler())
    admin_external.handle(
        endpoint,
        handler=AdminExternalHandler,
    )
