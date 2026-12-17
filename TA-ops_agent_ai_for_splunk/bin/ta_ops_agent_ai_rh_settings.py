
import import_declare_test

from splunktaucclib.rest_handler.endpoint import (
    field,
    validator,
    RestModel,
    MultipleModel,
)
from splunktaucclib.rest_handler import admin_external, util
from splunktaucclib.rest_handler.admin_external import AdminExternalHandler
import logging

util.remove_http_proxy_env_vars()


fields_observability = [
    field.RestField(
        'use_sim',
        required=False,
        encrypted=False,
        default=1,
        validator=None
    ), 
    field.RestField(
        'realm',
        required=False,
        encrypted=False,
        default=None,
        validator=None
    ), 
    field.RestField(
        'access_token',
        required=False,
        encrypted=True,
        default=None,
        validator=None
    )
]
model_observability = RestModel(fields_observability, name='observability')


fields_advanced = [
    field.RestField(
        'default_model',
        required=False,
        encrypted=False,
        default=None,
        validator=None
    ), 
    field.RestField(
        'service_account',
        required=False,
        encrypted=False,
        default=None,
        validator=None
    ), 
    field.RestField(
        'service_token',
        required=False,
        encrypted=True,
        default=None,
        validator=None
    ), 
    field.RestField(
        'allowed_roles',
        required=False,
        encrypted=False,
        default=None,
        validator=None
    ), 
    field.RestField(
        'report_index',
        required=False,
        encrypted=False,
        default='main',
        validator=None
    ), 
    field.RestField(
        'language',
        required=False,
        encrypted=False,
        default='en',
        validator=None
    ), 
    field.RestField(
        'max_steps',
        required=False,
        encrypted=False,
        default='12',
        validator=validator.Number(
            max_val=30, 
            min_val=3, 
        )
    ), 
    field.RestField(
        'max_seconds',
        required=False,
        encrypted=False,
        default='540',
        validator=validator.Number(
            max_val=3000, 
            min_val=60, 
        )
    ), 
    field.RestField(
        'max_per_hour',
        required=False,
        encrypted=False,
        default='30',
        validator=validator.Number(
            max_val=10000, 
            min_val=0, 
        )
    ), 
    field.RestField(
        'window_minutes',
        required=False,
        encrypted=False,
        default='30',
        validator=validator.Number(
            max_val=1440, 
            min_val=5, 
        )
    )
]
model_advanced = RestModel(fields_advanced, name='advanced')


fields_proxy = [
    field.RestField(
        'proxy_enabled',
        required=False,
        encrypted=False,
        default=None,
        validator=None
    ), 
    field.RestField(
        'proxy_type',
        required=False,
        encrypted=False,
        default='http',
        validator=None
    ), 
    field.RestField(
        'proxy_url',
        required=True,
        encrypted=False,
        default=None,
        validator=validator.AllOf(
            validator.String(
                max_len=4096, 
                min_len=0, 
            ), 
            validator.Pattern(
                regex=r"""^[a-zA-Z0-9][a-zA-Z0-9.\-]*$""", 
            )
        )
    ), 
    field.RestField(
        'proxy_port',
        required=True,
        encrypted=False,
        default=None,
        validator=validator.Number(
            max_val=65535, 
            min_val=1, 
            is_int=True, 
        )
    ), 
    field.RestField(
        'proxy_username',
        required=False,
        encrypted=False,
        default=None,
        validator=validator.String(
            max_len=50, 
            min_len=0, 
        )
    ), 
    field.RestField(
        'proxy_password',
        required=False,
        encrypted=True,
        default=None,
        validator=validator.String(
            max_len=8192, 
            min_len=0, 
        )
    ), 
    field.RestField(
        'proxy_rdns',
        required=False,
        encrypted=False,
        default=None,
        validator=None
    )
]
model_proxy = RestModel(fields_proxy, name='proxy')


fields_logging = [
    field.RestField(
        'loglevel',
        required=True,
        encrypted=False,
        default='INFO',
        validator=validator.Pattern(
            regex=r"""^DEBUG|INFO|WARNING|ERROR|CRITICAL$""", 
        )
    )
]
model_logging = RestModel(fields_logging, name='logging')


endpoint = MultipleModel(
    'ta_ops_agent_ai_settings',
    models=[
        model_observability, 
        model_advanced, 
        model_proxy, 
        model_logging
    ],
    need_reload=False,
)


if __name__ == '__main__':
    logging.getLogger().addHandler(logging.NullHandler())
    admin_external.handle(
        endpoint,
        handler=AdminExternalHandler,
    )
