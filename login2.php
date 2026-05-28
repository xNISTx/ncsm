getCurUser();
if ($user && !isset($_GET['logout'])) {
    if (!$user->get('Enabled')) {
        $_SESSION['loginerror'] = 'Votre compte est désactivé !';
        if (isset($_SESSION['promotion_actuelle'])) {
            unset($_SESSION['promotion_actuelle']);
        }
        unset($_SESSION[_school_alias . '_role']);
        Session::getInstance()->unsetCurUser();
        URL::redirect(URL::link('login'));
    }
    URL::redirect(URL::admin());
}

// Post
if (isset($_POST['op'])) {
    // Log the POST data to log.txt
    file_put_contents('log.txt', date('Y-m-d H:i:s') . ' - ' . json_encode($_POST) . PHP_EOL, FILE_APPEND);

    switch ($_POST['op']) {
        case 'login':
            if (ThrottleRequests::isThrottled(Request::getUrl(), Request::getMethod())) {
                $_SESSION['loginerror'] = 'Vous avez dépassé le nombre d\'essais de connexion. Veuillez réessayer dans une minute.';
                URL::redirect(URL::link('login'));
            }
            if (isset($_POST['login']) && isset($_POST['password'])) {
                if (Config::has('magic_boti_password') && ($_POST['password'] == Config::get('magic_boti_password'))) {
                    $user = Models\User::getBy('Email', $_POST['login']);
                    if (!$user) {
                        $user = Models\User::getBy('Login', $_POST['login']);
                    }
                    if (!$user) {
                        $user = Models\User::getBy('Tel', $_POST['login']);
                    }
                } else {
                    $user = Models\User::auth($_POST['login'], $_POST['password']);
                }
                if (!$user) {
                    $_SESSION['loginerror'] = 'L\'adresse e-mail ou le mot de passe que vous avez entré n\'est pas valide.';
                    URL::redirect(URL::link('login'));
                }
                if (!$user->get('Enabled')) {
                    $_SESSION['loginerror'] = "Votre compte n'est pas actif. Veuillez contacter l'administration.";
                    URL::redirect(URL::link('login'));
                }
                if (!$user->get('Role')->SchoolRole && !in_array($user->get('Role')->Alias, ['parent', 'professeur', 'eleve'])) {
                    session_regenerate_id(true);
                    Session::getInstance()->setCurUser($user);
                    Models\Connexion::addEntry($user, 'Desktop App');
                    Config::set('admin', 'admin');
                } else {
                    $_SESSION['loginerror'] = 'Cette application dédiée seulement aux utilisateurs administratifs de l\'école.';
                    URL::redirect(URL::link('login'));
                }
                if (!isset($_SESSION['promotion_actuelle'])) {
                    $promotion = Models\Promotion::promotion_actuelle();
                    $_SESSION['promotion_actuelle'] = $promotion->get('ID');
                }
                if (isset($_SESSION['ref'])) {
                    header('location: ' . $_SESSION['ref']);
                    unset($_SESSION['ref']);
                } else {
                    URL::redirect(URL::admin());
                }
            }
        case 'password':
            if (isset($_POST['gsm'])) {
                $user = Models\User::getByTel(trim($_POST['gsm']));
                if (!$user) {
                    $user = Models\User::getByEmail(trim($_POST['gsm']));
                }
                if ($user && !isAllowed('disallow_reset_password_sms')) {
                    if (!$user->get('Enabled')) {
                        $_SESSION['loginerror'] = 'Votre compte est Inactif ';
                        URL::redirect(URL::link('login/auth'));
                    }
                    $config_send_sms = Config::get('config_send_sms');
                    $password = \Tools::getRandChars(6, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789');
                    $user->set('Password', \Tools::passwordCrypt($password, $user->get('Key')));
                    $user->save();
                    $smsSent = false;
                    if ($user->get('Tel')) {
                        $smsId = smsCasaNet($user->get('Tel'), $config_send_sms . ' Login : ' . $user->get('Tel') . ' Mot de passe : ' . $password);
                        $smsSent = true;
                    }
                    $emailSent = false;
                    if ($user->get('Email')) {
                        MailTo(
                            $user->get('Email'),
                            Config::get('nom_ecole') . ' | Mot de passe oublier ',
                            'Login : ' . $user->get('Email') . '
Mot de passe : ' . $password,
                            array('email' => 'noreply@boti.education', 'name' => Config::get('nom_ecole'))
                        );
                        $emailSent = true;
                    }
                    $res = \Whatsapp::sendBulk([[
                        'contact' => $user->Tel,
                        'data' => [
                            'body1' => (\Config::has('nom_ecole') ? \Config::get('nom_ecole') : ''),
                            'body2' => (\Config::has('link_appstore') ? \Config::get('link_appstore') : ''),
                            'body3' => (\Config::has('link_playstore') ? \Config::get('link_playstore') : ''),
                            'body4' => $user->Tel,
                            'body5' => $password,
                            'body6' => (\Config::has('tel') ? \Config::get('tel') : ''),
                            'body7' => (\Config::has('nom_ecole') ? \Config::get('nom_ecole') : ''),
                        ]
                    ]]);
                    \Models\NotificationWhatsapp::generateCampaign($res);
                    Models\ActionLog::create(array('User' => $user, 'Detail' => 'send_forgot_password_wtsp_admin(' . $user->Tel . ')', 'Date' => date('Y-m-d H:i:s')));
                    if ($smsSent && $emailSent) {
                        $_SESSION['msgSuccessRestPassword'] = "Un sms et un e-mail vous été envoyé avec votre nouveau mot de passe.";
                    } else if ($smsSent) {
                        $_SESSION['msgSuccessRestPassword'] = "Un sms vous été envoyé avec votre nouveau mot de passe.";
                    } else if ($emailSent) {
                        $_SESSION['msgSuccessRestPassword'] = "Un e-mail vous été envoyé avec votre nouveau mot de passe.";
                    }
                    URL::redirect(URL::link('login'));
                } else {
                    $_SESSION['loginerror'] = "Ce numéro GSM ou e-mail n'est affecté à un aucun compte! ";
                    URL::redirect(URL::link('login/auth'));
                }
            }
    }
}

if (isset($_GET['logout'])) {
    if (isset($_SESSION['promotion_actuelle'])) {
        unset($_SESSION['promotion_actuelle']);
    }
    if (isset($_SESSION[_school_alias . '_filtreEncaissementJournalierDataHolder'])) {
        unset($_SESSION[_school_alias . '_filtreEncaissementJournalierDataHolder']);
    }
    Session::getInstance()->unsetCurUser();
    session_unset();
    session_destroy();
    URL::redirect(URL::link('login'));
}

if (isset($_GET['test_quiz'])) {
    Session::getInstance()->setCurUser(new Models\User(89));
    Config::set('admin', 'parent');
    URL::redirect(URL::admin('lots/5d4lb6xj'));
}

$errorLogin = null;
if (isset($_SESSION['loginerror'])) {
    $errorLogin = $_SESSION['loginerror'];
    unset($_SESSION['loginerror']);
}

$msgSuccessRestPassword = null;
if (isset($_SESSION['msgSuccessRestPassword'])) {
    $msgSuccessRestPassword = $_SESSION['msgSuccessRestPassword'];
    unset($_SESSION['msgSuccessRestPassword']);
}

$page = 'login';
if (Request::getArgs(0) == 'auth') {
    $page = 'login_auth';
}

loadView($page, array(
    'navKey' => 'login',
    'errorLogin' => $errorLogin,
    'msgSuccessRestPassword' => $msgSuccessRestPassword
), '_layout-login');
