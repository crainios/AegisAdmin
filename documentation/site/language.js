const languages = navigator.languages?.length ? navigator.languages : [navigator.language];
const preferred = languages.map(code => code.toLowerCase().split('-')[0])
    .find(code => ['fr', 'en'].includes(code));
location.replace('/' + (preferred || 'fr') + '/' + location.search + location.hash);
